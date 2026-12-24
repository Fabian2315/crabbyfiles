//! Crabby Event Viewer core: log sources, parsers, filtering,
//! export, gated clear, and a semantic agent API with permissions
//! and an audit log. Pure std, no dependencies; the binary
//! (`main.rs`) renders this with the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks).
//!
//! Sources, honestly by platform:
//! - Linux: systemd journal via `journalctl -o json` when present,
//!   readable plain-text files under `/var/log`, and the kernel ring
//!   buffer via `dmesg` (often permission-gated; the error is shown,
//!   never hidden).
//! - Windows: Application / System / Security channels are read via
//!   wevtapi FFI (`EvtQuery`/`EvtNext`/`EvtRender`, event XML parsed;
//!   see `winmac`). Security usually needs elevation.
//! - macOS: the unified log via `log show --style ndjson --last 10m`;
//!   readable `/var/log` files also work.
//!   Both are cross-checked and parser-tested, not yet run on real
//!   Windows/macOS hardware.
//!
//! Clearing: the viewer can clear its own in-memory view after an
//! explicit confirmation. It never truncates or deletes operating
//! system logs; `request_clear_system_logs` is gated and refuses.

use std::path::{Path, PathBuf};

pub mod access;
pub mod analytics;
pub mod correlate;
pub mod correlation;
pub mod i18n;
pub mod retention;
pub mod saved_views;
pub mod tail;

pub use access::{describe_view, event_label, Node as AccessNode, Role as AccessRole};
pub use analytics::{
    collapse_consecutive, crabby_log_dirs, crabby_sources, discover_crabby_logs_in,
    provider_rollup, sort_events, summary_line, time_histogram, EventSort, ProviderStat,
};
pub use correlate::{
    detect_incidents, find_escalations, format_duration, pair_recoveries, parse_view_query,
    plan_correlation, provider_health, BurstConfig, BurstIncident, BurstReport, CmpOp,
    CompiledView, CorrelationConfig, CorrelationPlan, Escalation, EscalationReport, HealthConfig,
    HealthGrade, ProviderHealth, ProviderHealthReport, QueryParseError, RecoveryPair,
    RecoveryReport, TextOp, UnrecoveredError, ViewExpr, ViewTerm, MAX_QUERY_DEPTH, MAX_QUERY_LEN,
};
pub use correlation::{
    correlate, detect_bursts, fingerprint, format_epoch_offset, group_events, offset_label,
    timeline, Burst, CorrelationReport, EventGroup, TimelineBucket,
};
pub use i18n::{tr, Locale, Msg};
pub use saved_views::{
    default_views_path, delete_view, load_views, parse_views, save_views, serialize_views,
    upsert_view, SavedView,
};
pub use tail::{TailBatch, TailWatcher};

mod winmac;
pub use winmac::{
    days_from_civil, mac_log_level, parse_iso8601_epoch, parse_mac_log_ndjson,
    parse_windows_event_xml, windows_level, xml_unescape,
};

// ---------- levels ----------

/// Severity, ordered least to most severe. Maps to syslog priorities
/// 7..=0 (debug, info, notice, warning, err, crit, alert, emerg);
/// notice folds into Info, alert/emerg into Critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Critical,
}

impl Level {
    pub const ALL: [Level; 5] = [
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
        Level::Critical,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Level::Debug => "Debug",
            Level::Info => "Info",
            Level::Warn => "Warning",
            Level::Error => "Error",
            Level::Critical => "Critical",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Level::Debug => "DBG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Critical => "CRIT",
        }
    }

    /// Syslog priority (0 emerg .. 7 debug) to level.
    pub fn from_syslog_priority(p: u8) -> Level {
        match p {
            0..=2 => Level::Critical,
            3 => Level::Error,
            4 => Level::Warn,
            5 | 6 => Level::Info,
            _ => Level::Debug,
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "debug" | "dbg" | "trace" => Some(Level::Debug),
            "info" | "information" | "notice" => Some(Level::Info),
            "warn" | "warning" => Some(Level::Warn),
            "error" | "err" => Some(Level::Error),
            "critical" | "crit" | "fatal" | "alert" | "emerg" => Some(Level::Critical),
            _ => None,
        }
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A set of levels shown by a filter (bitmask; all on by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelSet(pub u8);

impl Default for LevelSet {
    fn default() -> Self {
        LevelSet(0b1_1111)
    }
}

impl LevelSet {
    pub fn all() -> Self {
        Self::default()
    }
    pub fn only(level: Level) -> Self {
        LevelSet(level.bit())
    }
    /// This level and everything more severe.
    pub fn at_least(level: Level) -> Self {
        let mut m = 0u8;
        for l in Level::ALL {
            if l >= level {
                m |= l.bit();
            }
        }
        LevelSet(m)
    }
    pub fn contains(self, level: Level) -> bool {
        self.0 & level.bit() != 0
    }
    pub fn toggle(&mut self, level: Level) {
        self.0 ^= level.bit();
    }
    pub fn is_all(self) -> bool {
        self.0 == 0b1_1111
    }
}

/// Infer a level from message text when the source carries none
/// (plain log files, dmesg). Conservative: explicit severity words
/// only, so ordinary chatter stays Info.
pub fn infer_level(message: &str) -> Level {
    let m = message.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| m.contains(w));
    if has(&[
        "kernel panic",
        "fatal",
        "critical",
        "emergency",
        "segfault",
        "out of memory",
        "oom-kill",
    ]) {
        Level::Critical
    } else if has(&[
        "error",
        "failed",
        "failure",
        "exception",
        "traceback",
        "cannot ",
        "could not",
        "no such file",
        "permission denied",
    ]) {
        Level::Error
    } else if has(&[
        "warning",
        "warn:",
        "deprecated",
        "timeout",
        "timed out",
        "retrying",
        "not found",
        "refused",
    ]) {
        Level::Warn
    } else if has(&["debug", "trace:"]) {
        Level::Debug
    } else {
        Level::Info
    }
}

// ---------- events & sources ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Stable within one load (load order); newest has the largest id.
    pub id: u64,
    /// Human display timestamp as the source reported it
    /// (journal times are formatted in UTC; see module docs).
    pub time: String,
    /// Sortable key: epoch seconds when known, else a monotonic
    /// encoding of the naive timestamp, else the load index.
    pub sort_key: i64,
    pub level: Level,
    /// Source id this event came from (see [`Source::id`]).
    pub source: String,
    /// Unit / program / provider that emitted it, when known.
    pub provider: String,
    pub pid: Option<u32>,
    pub message: String,
    /// Original line, kept for the detail pane and honest export.
    pub raw: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Journal,
    LogFile,
    Dmesg,
    WindowsEventLog,
    MacUnifiedLog,
    Sample,
    /// Crabby's own app log file (see analytics::crabby_sources).
    CrabbyLog,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Journal => "systemd journal",
            SourceKind::LogFile => "log file",
            SourceKind::Dmesg => "kernel ring buffer",
            SourceKind::WindowsEventLog => "Windows Event Log",
            SourceKind::MacUnifiedLog => "macOS unified log",
            SourceKind::Sample => "sample data",
            SourceKind::CrabbyLog => "Crabby app log",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// Stable id: "journal", "dmesg", "file:/var/log/syslog",
    /// "win:System", "mac:unified", "sample".
    pub id: String,
    pub label: String,
    pub kind: SourceKind,
    /// Path or channel detail shown under the label.
    pub detail: String,
    /// False for honest stubs and unreadable files; `note` says why.
    pub available: bool,
    pub note: String,
}

impl Source {
    fn new(id: &str, label: &str, kind: SourceKind, detail: &str) -> Self {
        Source {
            id: id.into(),
            label: label.into(),
            kind,
            detail: detail.into(),
            available: true,
            note: String::new(),
        }
    }
}

/// Is `name` on PATH (or an absolute path that exists)?
#[cfg(target_os = "linux")]
fn on_path(name: &str) -> bool {
    if name.contains('/') {
        return Path::new(name).exists();
    }
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(name).exists()))
        .unwrap_or(false)
}

/// Discover the log sources this machine actually offers.
/// Unavailable platform channels are still listed, marked as stubs,
/// so the UI can explain instead of silently omitting them.
pub fn discover_sources() -> Vec<Source> {
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if on_path("journalctl") {
            out.push(Source::new(
                "journal",
                "System journal",
                SourceKind::Journal,
                "journalctl -o json",
            ));
        } else {
            let mut s = Source::new(
                "journal",
                "System journal",
                SourceKind::Journal,
                "journalctl -o json",
            );
            s.available = false;
            s.note = "journalctl not found on PATH".into();
            out.push(s);
        }
        if on_path("dmesg") {
            out.push(Source::new(
                "dmesg",
                "Kernel messages",
                SourceKind::Dmesg,
                "dmesg (may need permission)",
            ));
        }
    }

    #[cfg(windows)]
    for channel in ["Application", "System", "Security"] {
        let mut s = Source::new(
            &format!("win:{channel}"),
            &format!("{channel} log"),
            SourceKind::WindowsEventLog,
            "Windows Event Log channel (wevtapi EvtQuery)",
        );
        s.note = if channel == "Security" {
            "Usually needs administrator privileges; unverified on hardware.".into()
        } else {
            "Read via wevtapi FFI; unverified on hardware.".into()
        };
        out.push(s);
    }

    #[cfg(target_os = "macos")]
    {
        let mut s = Source::new(
            "mac:unified",
            "Unified log",
            SourceKind::MacUnifiedLog,
            "log show --style ndjson --last 10m",
        );
        s.note = "Last 10 minutes via log show; unverified on hardware.".into();
        out.push(s);
    }

    out.extend(crabby_sources());
    out.extend(discover_log_files(Path::new("/var/log")));
    out
}

/// Plain-text, readable files directly under `dir` (rotated/compressed
/// and binary accounting files are skipped, not misparsed).
pub fn discover_log_files(dir: &Path) -> Vec<Source> {
    const SKIP_SUFFIX: [&str; 8] = [".gz", ".xz", ".zst", ".bz2", ".1", ".old", ".bak", ".swp"];
    const SKIP_NAME: [&str; 5] = ["btmp", "wtmp", "lastlog", "faillog", "tallylog"];
    let mut files: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if SKIP_NAME.contains(&name.as_str())
                || SKIP_SUFFIX.iter().any(|s| name.ends_with(s))
                || name.chars().last().is_some_and(|c| c.is_ascii_digit())
            {
                continue;
            }
            if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
        .into_iter()
        .take(40)
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut s = Source::new(
                &format!("file:{}", path.display()),
                &name,
                SourceKind::LogFile,
                &path.display().to_string(),
            );
            if std::fs::File::open(&path).is_err() {
                s.available = false;
                s.note = "not readable by this user".into();
            }
            s
        })
        .collect()
}

/// Load up to `limit` most recent events from one source, oldest
/// first. Errors are returned verbatim (permission, missing tool)
/// so callers can show them instead of an empty list.
pub fn load_source(source: &Source, limit: usize) -> Result<Vec<Event>, String> {
    if !source.available {
        return Err(if source.note.is_empty() {
            format!("{} is not available on this system", source.label)
        } else {
            source.note.clone()
        });
    }
    let limit = limit.clamp(1, 20_000);
    match source.kind {
        SourceKind::Journal => load_journal(limit),
        SourceKind::Dmesg => load_dmesg(limit),
        SourceKind::LogFile => {
            let path = source.id.strip_prefix("file:").unwrap_or(&source.detail);
            load_log_file(Path::new(path), &source.id, limit)
        }
        SourceKind::Sample => Ok(sample_events()),
        SourceKind::CrabbyLog => {
            let path = source.id.strip_prefix("crabby:").unwrap_or(&source.detail);
            load_log_file(Path::new(path), &source.id, limit)
        }
        SourceKind::WindowsEventLog => {
            #[cfg(windows)]
            {
                let channel = source.id.strip_prefix("win:").unwrap_or("System");
                winmac::load_windows_channel(channel, limit)
            }
            #[cfg(not(windows))]
            {
                Err("Windows Event Log is only readable on Windows".into())
            }
        }
        SourceKind::MacUnifiedLog => {
            #[cfg(target_os = "macos")]
            {
                winmac::load_mac_unified(limit)
            }
            #[cfg(not(target_os = "macos"))]
            {
                Err("macOS unified log is only readable on macOS".into())
            }
        }
    }
}

fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    // Bounded: drained stdout+stderr, byte cap, deadline kill,
    // pinned PATH / cleared env (journalctl/dmesg need neither).
    match run_bounded_cmd(
        program,
        args,
        std::time::Duration::from_secs(15),
        8 * 1024 * 1024,
    ) {
        Ok(o) if o.timed_out => Err(format!("{program} timed out after 15s")),
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Err(if err.is_empty() {
                format!("{program} exited with {}", o.status)
            } else if err.starts_with(program) {
                err
            } else {
                format!("{program}: {err}")
            })
        }
        Err(e) => Err(format!("could not run {program}: {e}")),
    }
}

fn load_journal(limit: usize) -> Result<Vec<Event>, String> {
    let n = limit.to_string();
    let text = run_capture(
        "journalctl",
        &["-o", "json", "-n", &n, "--no-pager", "--quiet"],
    )?;
    Ok(parse_journal_json(&text, "journal"))
}

fn load_dmesg(limit: usize) -> Result<Vec<Event>, String> {
    // --color=never is supported by util-linux dmesg; if an older
    // dmesg rejects it, fall back to plain output.
    let text = run_capture("dmesg", &["--color=never"]).or_else(|_| run_capture("dmesg", &[]))?;
    let mut events = parse_dmesg(&text, "dmesg");
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    Ok(events)
}

/// Read the tail of a log file (last ~2 MiB) and parse its lines.
pub fn load_log_file(path: &Path, source_id: &str, limit: usize) -> Result<Vec<Event>, String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let len = meta.len();
    const TAIL: u64 = 2 * 1024 * 1024;
    if len > TAIL {
        let _ = f.seek(SeekFrom::Start(len - TAIL));
    }
    let mut buf = Vec::new();
    f.take(TAIL)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&buf);
    // If we seeked into the middle, drop the partial first line.
    let text: &str = if len > TAIL {
        text.split_once('\n').map(|(_, rest)| rest).unwrap_or(&text)
    } else {
        &text
    };
    let mut events = parse_log_text(text, source_id);
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    Ok(events)
}

// ---------- time formatting (no date crate) ----------

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Clamp to year 0000..=9999 so hostile epochs cannot overflow.
    let z = z.clamp(-719_528, 2_932_896) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "2026-12-15 21:33:33 UTC" from epoch seconds.
pub fn format_epoch_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn month_number(name: &str) -> Option<i64> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn hms_to_secs(hms: &str) -> Option<i64> {
    // Exactly HH:MM:SS, zero-padded digits, real ranges. Junk
    // seconds must not silently become :00.
    let f: Vec<&str> = hms.split(':').collect();
    if f.len() != 3
        || f.iter()
            .any(|x| x.len() != 2 || !x.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let h: i64 = f[0].parse().ok()?;
    let m: i64 = f[1].parse().ok()?;
    let s: i64 = f[2].parse().ok()?;
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some(h * 3600 + m * 60 + s)
}

/// Canonical pid spelling as the exporter writes it: digits, no
/// sign, no leading zeros (except "0" itself).
pub(crate) fn canonical_pid(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

// ---------- parsers ----------

/// Minimal JSON field extraction for journald's flat objects.
/// Handles string escapes (including \uXXXX surrogate pairs),
/// numbers, and byte-array values (journald encodes non-UTF-8
/// MESSAGE fields as arrays of byte values).
fn json_field<'a>(line: &'a str, key: &str) -> Option<JsonValue<'a>> {
    // Structural top-level scan: only real object keys count. A
    // `"key":` spelled inside a string value or a nested object
    // mints nothing, and a duplicate top-level key poisons the
    // field (neither occurrence is trusted).
    fn skip_ws(s: &str) -> &str {
        s.trim_start_matches([' ', '\t', '\n', '\r'])
    }
    fn scan_string(s: &str) -> Option<usize> {
        // s starts after the opening quote; returns bytes consumed
        // including the closing quote, None if unterminated.
        let mut chars = s.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return Some(i + 1),
                '\\' => {
                    chars.next()?;
                }
                c if c.is_control() => return None,
                _ => {}
            }
        }
        None
    }
    fn scan_value(s: &str) -> Option<usize> {
        match s.chars().next()? {
            '"' => scan_string(&s[1..]).map(|n| n + 1),
            '{' | '[' => {
                // Bracket types must match: `[}]`/`{]` is malformed
                // JSON, not a nested value to skip over.
                let mut stack: Vec<char> = Vec::new();
                let mut rest = s;
                loop {
                    let c = rest.chars().next()?;
                    match c {
                        '"' => {
                            let n = scan_string(&rest[1..])?;
                            rest = &rest[1 + n..];
                            continue;
                        }
                        '{' => stack.push('}'),
                        '[' => stack.push(']'),
                        '}' | ']' => {
                            if stack.pop() != Some(c) {
                                return None;
                            }
                            if stack.is_empty() {
                                return Some(s.len() - rest.len() + c.len_utf8());
                            }
                        }
                        _ => {}
                    }
                    if stack.len() > 128 {
                        return None;
                    }
                    rest = &rest[c.len_utf8()..];
                }
            }
            _ => {
                let end = s
                    .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                    .unwrap_or(s.len());
                (end > 0).then_some(end)
            }
        }
    }

    let mut rest = skip_ws(line).strip_prefix('{')?;
    let mut found: Option<JsonValue<'a>> = None;
    let mut after_comma = false;
    loop {
        rest = skip_ws(rest);
        if !after_comma {
            if let Some(tail) = rest.strip_prefix('}') {
                // Nothing but whitespace may follow the object.
                return skip_ws(tail).is_empty().then_some(found).flatten();
            }
        }
        let key_body = rest.strip_prefix('"')?;
        let key_len = scan_string(key_body)?;
        let (decoded_key, _) = parse_json_string(&key_body[..key_len - 1]);
        rest = skip_ws(&key_body[key_len..]);
        rest = skip_ws(rest.strip_prefix(':')?);
        let value_len = scan_value(rest)?;
        if decoded_key == key {
            if found.is_some() {
                return None;
            }
            found = Some(parse_json_value(&rest[..value_len]));
        }
        after_comma = false;
        rest = skip_ws(&rest[value_len..]);
        if let Some(tail) = rest.strip_prefix(',') {
            rest = tail;
            after_comma = true;
            continue;
        }
        if rest.starts_with('}') {
            continue;
        }
        return None;
    }
}

enum JsonValue<'a> {
    Str(String),
    Raw(&'a str),
}

fn parse_json_value(s: &str) -> JsonValue<'_> {
    if let Some(rest) = s.strip_prefix('"') {
        JsonValue::Str(parse_json_string(rest).0)
    } else if s.starts_with('[') {
        // Byte array -> lossy string. Every entry must be a
        // canonical byte; invalid entries are not silently
        // dropped into a clean-looking message.
        let end = s.find(']').unwrap_or(s.len());
        let inner = s[1..end].trim();
        let mut bytes: Vec<u8> = Vec::new();
        let mut valid = true;
        if !inner.is_empty() {
            for v in inner.split(',') {
                let v = v.trim();
                match v.parse::<u8>() {
                    Ok(b)
                        if !v.is_empty()
                            && v.bytes().all(|c| c.is_ascii_digit())
                            && !(v.len() > 1 && v.starts_with('0')) =>
                    {
                        bytes.push(b)
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
        }
        if valid {
            JsonValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            JsonValue::Str("\u{fffd}".into())
        }
    } else {
        let end = s
            .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
            .unwrap_or(s.len());
        JsonValue::Raw(&s[..end])
    }
}

/// Parse the body of a JSON string (after the opening quote).
/// Returns the decoded string and bytes consumed including the
/// closing quote.
fn parse_json_string(s: &str) -> (String, usize) {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return (out, i + 1),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '/')) => out.push('/'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 'b')) => out.push('\u{0008}'),
                Some((_, 'f')) => out.push('\u{000c}'),
                Some((_, 'u')) => {
                    let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                    let cp = if hex.len() == 4 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        u32::from_str_radix(&hex, 16).unwrap_or(0xfffd)
                    } else {
                        0xfffd
                    };
                    if (0xd800..0xdc00).contains(&cp) {
                        // Consume a following \uXXXX only when it is a
                        // real low surrogate; a lone high surrogate
                        // must not eat the text after it.
                        let mut look = chars.clone();
                        let rest: String = look.by_ref().take(6).map(|(_, c)| c).collect();
                        let low = rest
                            .strip_prefix("\\u")
                            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .filter(|l| (0xdc00..0xe000).contains(l));
                        match low {
                            Some(low) => {
                                chars = look;
                                let cp = 0x1_0000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            }
                            None => out.push('\u{fffd}'),
                        }
                    } else {
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                }
                // Invalid escape: replacement char, never identity
                // laundering of the escaped character.
                Some((_, _)) => out.push('\u{fffd}'),
                None => break,
            },
            other => out.push(other),
        }
    }
    (out, s.len())
}

/// Canonical decimal for journal numeric fields: digits only (a
/// leading `-` for signed), no `+`, no leading zeros, no `-0`.
/// journald writes exactly this form.
fn canonical_num(s: &str, signed: bool) -> bool {
    let digits = if signed {
        s.strip_prefix('-').unwrap_or(s)
    } else {
        s
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !(digits.len() > 1 && digits.starts_with('0'))
        && s != "-0"
}

/// Exact JSON raw literal: `true`/`false` or a canonical JSON
/// number. `truely`/`01`/`+1`/`NaN` mint no field identity.
fn valid_json_raw(r: &str) -> bool {
    if matches!(r, "true" | "false") {
        return true;
    }
    let (mantissa, exp) = match r.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (r, None),
    };
    if let Some(e) = exp {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let int = int.strip_prefix('-').unwrap_or(int);
    !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && !(int.len() > 1 && int.starts_with('0'))
}

fn json_string(line: &str, key: &str) -> Option<String> {
    match json_field(line, key) {
        Some(JsonValue::Str(s)) if !s.is_empty() => Some(
            // Decoded format/bidi/control chars (e.g. \u202e in a
            // message or provider) are replacement-marked, never
            // handed to the UI as spoofing identity. \n/\t/\r in a
            // message body stay.
            s.chars()
                .map(|c| {
                    if (c as u32 & 0xffff) >= 0xfffe
                        || c.is_control() && !matches!(c, '\t' | '\n' | '\r')
                        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}' | '\u{fffe}' | '\u{ffff}')
                    {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect(),
        ),
        Some(JsonValue::Raw(r)) if valid_json_raw(r) => Some(r.to_string()),
        _ => None,
    }
}

/// Parse `journalctl -o json` output (one JSON object per line).
pub fn parse_journal_json(text: &str, source_id: &str) -> Vec<Event> {
    let mut out = Vec::new();
    // split, not lines(): lines() would strip a CR and repair
    // CRLF into canonical ndjson.
    for line in text.split('\n') {
        // Canonical ndjson like mac: one exact JSON object per
        // line; padded/CRLF lines mint no event.
        if line.is_empty() || !line.starts_with('{') || !line.ends_with('}') {
            continue;
        }
        let message = json_string(line, "MESSAGE").unwrap_or_default();
        let priority: u8 = json_string(line, "PRIORITY")
            .filter(|v| canonical_num(v, false))
            .and_then(|v| v.parse().ok())
            .unwrap_or(6);
        let micros: i64 = json_string(line, "__REALTIME_TIMESTAMP")
            .filter(|v| canonical_num(v, true))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let provider = json_string(line, "_SYSTEMD_UNIT")
            .or_else(|| json_string(line, "SYSLOG_IDENTIFIER"))
            .or_else(|| json_string(line, "_COMM"))
            .unwrap_or_else(|| "system".into());
        let pid = json_string(line, "_PID")
            .or_else(|| json_string(line, "SYSLOG_PID"))
            .filter(|v| canonical_num(v, false))
            .and_then(|v| v.parse().ok());
        let id = out.len() as u64;
        out.push(Event {
            id,
            time: if micros > 0 {
                format_epoch_utc(micros / 1_000_000)
            } else {
                String::new()
            },
            sort_key: if micros > 0 {
                micros / 1_000_000
            } else {
                id as i64
            },
            level: Level::from_syslog_priority(priority),
            source: source_id.into(),
            provider,
            pid,
            message,
            raw: line.to_string(),
        });
    }
    out
}

/// Parse one syslog-ish line. Recognises:
/// - classic: `Dec 15 21:33:33 host unit[123]: message`
/// - ISO:     `2026-12-15T21:33:33.123+00:00 host unit: message`
/// - anything else: kept whole as an Info/inferred event, never dropped.
pub fn parse_syslog_line(line: &str, source_id: &str, id: u64) -> Event {
    let raw = line.to_string();
    let fallback = |message: &str| Event {
        id,
        time: String::new(),
        sort_key: id as i64,
        level: infer_level(message),
        source: source_id.into(),
        provider: String::new(),
        pid: None,
        message: message.trim().to_string(),
        raw: raw.clone(),
    };

    // ISO timestamp prefix.
    if line.len() > 19
        && line.as_bytes().get(4) == Some(&b'-')
        && line.as_bytes().get(7) == Some(&b'-')
        && (line.as_bytes().get(10) == Some(&b'T') || line.as_bytes().get(10) == Some(&b' '))
    {
        let date = &line[..10];
        let time = &line[11..19];
        let date_ok = crate::winmac::parse_iso8601_epoch(&format!("{date}T{time}Z")).is_some();
        if let (true, Some(secs)) = (date_ok, hms_to_secs(time)) {
            let rest = line[19..].trim_start_matches(|c: char| {
                c.is_ascii_digit() || matches!(c, '.' | '+' | '-' | ':' | 'Z' | ' ')
            });
            // rest is usually "host unit[pid]: msg"; some writers
            // omit the host, so retry without the first token.
            let (provider, pid, message) = match split_provider(rest) {
                (p, pid, m) if !p.is_empty() => (p, pid, m),
                _ => match rest.split_once(char::is_whitespace) {
                    Some((_, after_host)) => split_provider(after_host.trim_start()),
                    None => split_provider(rest),
                },
            };
            let ymd: i64 = date.replace('-', "").parse().unwrap_or(0);
            return Event {
                id,
                time: format!("{date} {time}"),
                sort_key: ymd * 86_400 + secs,
                level: infer_level(&message),
                source: source_id.into(),
                provider,
                pid,
                message,
                raw,
            };
        }
    }

    // Classic BSD syslog: "Dec 15 21:33:33 host unit[pid]: msg"
    // (day may be space-padded: "Dec  5 ...").
    let mut parts = line.splitn(4, ' ');
    if let (Some(mon), Some(day), Some(hms)) = (parts.next(), parts.next(), parts.next()) {
        // Re-split properly to absorb the padded-day double space.
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 5 {
            let day_ok = fields[1].parse::<i64>().ok().filter(|d| {
                let dim = match month_number(fields[0]) {
                    Some(1 | 3 | 5 | 7 | 8 | 10 | 12) => 31,
                    Some(4 | 6 | 9 | 11) => 30,
                    Some(2) => 29,
                    _ => 0,
                };
                *d >= 1
                    && *d <= dim
                    && fields[1].bytes().all(|c| c.is_ascii_digit())
                    && fields[1].len() <= 2
            });
            if let (Some(month), Some(day_n), Some(secs)) =
                (month_number(fields[0]), day_ok, hms_to_secs(fields[2]))
            {
                // fields[3] is the hostname; the rest is unit + message.
                // Scan past the first four whitespace-separated fields
                // (absorbs the space-padded day: "Dec  5 ...").
                let mut after_host = line;
                for _ in 0..4 {
                    after_host = after_host.trim_start();
                    match after_host.find(char::is_whitespace) {
                        Some(i) => after_host = &after_host[i..],
                        None => {
                            after_host = "";
                            break;
                        }
                    }
                }
                let after_host = after_host.trim_start();
                let (provider, pid, message) = split_provider(after_host);
                return Event {
                    id,
                    time: format!("{} {:>2} {}", fields[0], day_n, fields[2]),
                    sort_key: ((month * 31 + day_n) * 86_400) + secs,
                    level: infer_level(&message),
                    source: source_id.into(),
                    provider,
                    pid,
                    message,
                    raw,
                };
            }
        }
        let _ = (mon, day, hms);
    }

    fallback(line)
}

/// "unit[123]: message" / "unit: message" / "message" ->
/// (provider, pid, message).
fn split_provider(rest: &str) -> (String, Option<u32>, String) {
    let rest = rest.trim();
    if let Some(colon) = rest.find(": ") {
        let head = &rest[..colon];
        // A provider head is short and has no spaces.
        if !head.is_empty() && head.len() <= 64 && !head.contains(' ') {
            let (provider, pid) = match head.split_once('[') {
                // Exactly "name[pid]": canonical pid spelling and a
                // single closing bracket. "[+1934]"/"[01934]"/
                // "[1934]]"/unclosed are not a pid, and an empty
                // name is not a provider.
                Some((name, pid_part)) if !name.is_empty() => (
                    name.to_string(),
                    pid_part
                        .strip_suffix(']')
                        .filter(|p| !p.contains(']'))
                        .and_then(canonical_pid),
                ),
                Some(_) => (String::new(), None),
                None => (head.to_string(), None),
            };
            return (provider, pid, rest[colon + 2..].trim().to_string());
        }
    }
    (String::new(), None, rest.to_string())
}

/// Parse a whole plain-text log (syslog lines and anything else).
pub fn parse_log_text(text: &str, source_id: &str) -> Vec<Event> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| parse_syslog_line(l, source_id, i as u64))
        .collect()
}

/// Parse `dmesg` output: `[ 123.456789] message` (seconds since
/// boot) or `dmesg -T` style `[Tue Dec 15 21:33:33 2026] message`.
pub fn parse_dmesg(text: &str, source_id: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let id = out.len() as u64;
        let (time, sort_key, message) = if let Some(rest) = line.strip_prefix('[') {
            match rest.split_once(']') {
                Some((stamp, msg)) => {
                    let stamp = stamp.trim();
                    let secs_ok = stamp.parse::<f64>().ok().filter(|v| {
                        v.is_finite()
                            && *v >= 0.0
                            && *v < 9.0e15
                            && stamp.bytes().all(|c| c.is_ascii_digit() || c == b'.')
                            && stamp.matches('.').count() <= 1
                    });
                    if let Some(secs) = secs_ok {
                        (
                            format!("+{secs:.1}s since boot"),
                            secs as i64,
                            msg.trim().to_string(),
                        )
                    } else {
                        (stamp.to_string(), id as i64, msg.trim().to_string())
                    }
                }
                None => (String::new(), id as i64, line.trim().to_string()),
            }
        } else {
            (String::new(), id as i64, line.trim().to_string())
        };
        out.push(Event {
            id,
            time,
            sort_key,
            level: infer_level(&message),
            source: source_id.into(),
            provider: "kernel".into(),
            pid: None,
            message,
            raw: line.to_string(),
        });
    }
    out
}

// ---------- filter / query ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Case-insensitive search: every whitespace-separated term must
    /// appear somewhere in message, provider, source or level label.
    pub query: String,
    pub levels: LevelSet,
    /// Restrict to one source id; None means every loaded source.
    pub source: Option<String>,
    /// Restrict to one provider (unit/program), case-insensitive
    /// exact match; None means every provider.
    pub provider: Option<String>,
    /// Inclusive sort-key bounds (epoch seconds for journal events).
    /// Events with no known time (sort_key <= 0) are excluded when
    /// either bound is set, rather than silently passing.
    pub from_key: Option<i64>,
    pub to_key: Option<i64>,
}

impl Filter {
    pub fn matches(&self, e: &Event) -> bool {
        if !self.levels.contains(e.level) {
            return false;
        }
        if let Some(src) = &self.source {
            if &e.source != src {
                return false;
            }
        }
        if let Some(provider) = &self.provider {
            if !e.provider.eq_ignore_ascii_case(provider.trim()) {
                return false;
            }
        }
        if self.from_key.is_some() || self.to_key.is_some() {
            if e.sort_key <= 0 {
                return false;
            }
            if self.from_key.is_some_and(|from| e.sort_key < from) {
                return false;
            }
            if self.to_key.is_some_and(|to| e.sort_key > to) {
                return false;
            }
        }
        let hay = format!(
            "{} {} {} {}",
            e.message,
            e.provider,
            e.source,
            e.level.label()
        )
        .to_ascii_lowercase();
        self.query
            .split_whitespace()
            .all(|term| hay.contains(&term.to_ascii_lowercase()))
    }
}

/// Filtered events, newest first (sort_key, then load id).
pub fn query_events<'a>(events: &'a [Event], filter: &Filter) -> Vec<&'a Event> {
    let mut out: Vec<&Event> = events.iter().filter(|e| filter.matches(e)).collect();
    out.sort_by(|a, b| b.sort_key.cmp(&a.sort_key).then(b.id.cmp(&a.id)));
    out
}

/// Count per level, in Level::ALL order.
pub fn level_counts(events: &[Event]) -> [(Level, usize); 5] {
    let mut counts = [(Level::Debug, 0); 5];
    for (i, l) in Level::ALL.iter().enumerate() {
        counts[i] = (*l, events.iter().filter(|e| e.level == *l).count());
    }
    counts
}

// ---------- export ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    Csv,
    Json,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Option<ExportFormat> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "txt" | "log" => Some(ExportFormat::Text),
            "csv" => Some(ExportFormat::Csv),
            "json" => Some(ExportFormat::Json),
            _ => None,
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Text => "txt",
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Text => "Text",
            ExportFormat::Csv => "CSV",
            ExportFormat::Json => "JSON",
        }
    }
}

fn csv_escape(s: &str) -> String {
    // Formula-injection guard: log text is attacker-controlled.
    // Spreadsheet importers may trim leading whitespace (spaces,
    // tabs, CR) before deciding a cell is a formula, so the
    // guard looks past it — `" =cmd"`, `"\t=cmd"` and
    // `"\r=cmd"` are guarded exactly like `"=cmd"`.
    let guarded = if s.trim_start().starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    // RFC 4180 quoting, plus leading/trailing whitespace is
    // quoted so it survives parsers that trim unquoted fields
    // (and a bare CR can never split the record).
    if guarded.contains([',', '"', '\n', '\r'])
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Export events in the given order (callers pass newest-first from
/// [`query_events`], or oldest-first for a chronological file).
pub fn export_events(events: &[&Event], format: ExportFormat) -> String {
    match format {
        ExportFormat::Text => {
            events
                .iter()
                .map(|e| {
                    format!(
                        "{} [{}] {}{}: {}",
                        if e.time.is_empty() { "-" } else { &e.time },
                        e.level.label(),
                        if e.provider.is_empty() {
                            e.source.as_str()
                        } else {
                            e.provider.as_str()
                        },
                        e.pid.map(|p| format!("[{p}]")).unwrap_or_default(),
                        e.message
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
                + if events.is_empty() { "" } else { "\n" }
        }
        ExportFormat::Csv => {
            let mut out = String::from("time,level,source,provider,pid,message\n");
            for e in events {
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&e.time),
                    e.level.label(),
                    csv_escape(&e.source),
                    csv_escape(&e.provider),
                    e.pid.map(|p| p.to_string()).unwrap_or_default(),
                    csv_escape(&e.message)
                ));
            }
            out
        }
        ExportFormat::Json => {
            let mut out = String::from("[\n");
            for (i, e) in events.iter().enumerate() {
                out.push_str(&format!(
                    "  {{\"time\": \"{}\", \"level\": \"{}\", \"source\": \"{}\", \"provider\": \"{}\", \"pid\": {}, \"message\": \"{}\"}}{}\n",
                    json_escape(&e.time),
                    e.level.label(),
                    json_escape(&e.source),
                    json_escape(&e.provider),
                    e.pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
                    json_escape(&e.message),
                    if i + 1 == events.len() { "" } else { "," }
                ));
            }
            out.push_str("]\n");
            out
        }
    }
}

// ---------- clear (gated) ----------

/// Clear the in-memory view. Requires explicit confirmation; this
/// never touches the operating system's logs.
pub fn clear_view(events: &mut Vec<Event>, confirmed: bool) -> Result<usize, String> {
    if !confirmed {
        return Err("Clearing the view needs explicit confirmation".into());
    }
    let n = events.len();
    events.clear();
    Ok(n)
}

/// Clearing/truncating real system logs is gated off: it destroys
/// audit evidence, usually needs admin rights, and each platform
/// has its own retention tooling (`journalctl --vacuum-*`, Event
/// Log channel policy, `log` retention). This always refuses and
/// explains; it exists so the gate is explicit and tested rather
/// than an accidental `rm` somewhere.
pub fn request_clear_system_logs(source: &Source, confirmed: bool) -> Result<(), String> {
    let _ = confirmed;
    Err(format!(
        "Refusing to clear {} ({}): Crabby Event Viewer never truncates system logs. \
         Use the platform retention tool instead (journalctl --vacuum-time, \
         Event Viewer channel policy, or log retention settings). \
         Clearing the in-memory view is available and safe.",
        source.label,
        source.kind.label()
    ))
}

// ---------- semantic agent API (permissions + audit) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Permission {
    /// List sources and query events.
    ReadLogs,
    /// Export events to text/CSV/JSON.
    ExportLogs,
    /// Clear the in-memory view (never system logs).
    ClearView,
    /// Clear system logs. Grantable in name only: the operation
    /// itself is gated and always refuses (see above).
    ClearSystemLogs,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadLogs => "read_logs",
            Permission::ExportLogs => "export_logs",
            Permission::ClearView => "clear_view",
            Permission::ClearSystemLogs => "clear_system_logs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub action: String,
    pub detail: String,
    pub allowed: bool,
}

/// Semantic API an agent (or the GUI) drives instead of scraping
/// pixels: `list_sources`, `load`, `query`, `export`, `clear_view`.
/// Every call is permission-checked and appended to the audit log,
/// including denials.
pub struct AgentApi {
    granted: Vec<Permission>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    next_seq: u64,
    sources: Vec<Source>,
    events: Vec<Event>,
    views: Vec<SavedView>,
}

impl AgentApi {
    pub fn new(granted: Vec<Permission>) -> Self {
        AgentApi {
            granted,
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
            sources: discover_sources(),
            events: Vec::new(),
            views: default_views_path()
                .and_then(|p| load_views(&p).ok())
                .unwrap_or_default(),
        }
    }

    /// For tests and the sample preview: inject sources/events.
    pub fn with_data(granted: Vec<Permission>, sources: Vec<Source>, events: Vec<Event>) -> Self {
        AgentApi {
            granted,
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
            sources,
            events,
            views: Vec::new(),
        }
    }

    fn record(&mut self, action: &str, detail: String, allowed: bool) {
        // next_seq is stored separately so seq stays monotonic
        // after the retention cap drops older entries.
        let seq = self.next_seq;
        self.next_seq += 1;
        self.audit.push(AuditEntry {
            seq,
            action: cap_audit_field(action),
            detail: cap_audit_field(&detail),
            allowed,
        });
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            self.audit.drain(..excess);
            self.audit_dropped += excess as u64;
        }
    }
    /// Older audit entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }

    fn require(&mut self, perm: Permission, action: &str) -> Result<(), String> {
        if self.granted.contains(&perm) {
            Ok(())
        } else {
            let msg = format!("permission {} not granted", perm.label());
            self.record(action, msg.clone(), false);
            Err(msg)
        }
    }

    pub fn list_sources(&mut self) -> Result<Vec<Source>, String> {
        self.require(Permission::ReadLogs, "list_sources")?;
        self.record(
            "list_sources",
            format!("{} sources", self.sources.len()),
            true,
        );
        Ok(self.sources.clone())
    }

    /// Load (or reload) one source into the view; returns count.
    pub fn load(&mut self, source_id: &str, limit: usize) -> Result<usize, String> {
        self.require(Permission::ReadLogs, "load")?;
        let source = self
            .sources
            .iter()
            .find(|s| s.id == source_id)
            .cloned()
            .ok_or_else(|| {
                let msg = format!("unknown source {source_id:?}");
                self.record("load", msg.clone(), false);
                msg
            })?;
        match load_source(&source, limit) {
            Ok(events) => {
                let n = events.len();
                self.events = events;
                self.record("load", format!("{source_id}: {n} events"), true);
                Ok(n)
            }
            Err(e) => {
                self.record("load", format!("{source_id}: {e}"), false);
                Err(e)
            }
        }
    }

    pub fn query(&mut self, filter: &Filter, limit: usize) -> Result<Vec<Event>, String> {
        self.require(Permission::ReadLogs, "query")?;
        let out: Vec<Event> = query_events(&self.events, filter)
            .into_iter()
            .take(limit.clamp(1, 20_000))
            .cloned()
            .collect();
        // Audit the shape, not the text: a query can itself contain
        // the secret being searched for (token, hostname, username).
        self.record(
            "query",
            format!(
                "query_len={} levels={:05b} -> {} events",
                filter.query.len(),
                filter.levels.0,
                out.len()
            ),
            true,
        );
        Ok(out)
    }

    pub fn export(&mut self, format: ExportFormat, filter: &Filter) -> Result<String, String> {
        self.require(Permission::ExportLogs, "export")?;
        let rows = query_events(&self.events, filter);
        let n = rows.len();
        let text = export_events(&rows, format);
        self.record(
            "export",
            format!("{}: {n} events, {} bytes", format.label(), text.len()),
            true,
        );
        Ok(text)
    }

    pub fn clear_view(&mut self, confirmed: bool) -> Result<usize, String> {
        self.require(Permission::ClearView, "clear_view")?;
        match clear_view(&mut self.events, confirmed) {
            Ok(n) => {
                self.record("clear_view", format!("cleared {n} events from view"), true);
                Ok(n)
            }
            Err(e) => {
                self.record("clear_view", e.clone(), false);
                Err(e)
            }
        }
    }

    /// Always refused by the gate, even with the permission and
    /// confirmation; the attempt is audited either way.
    pub fn clear_system_logs(&mut self, source_id: &str, confirmed: bool) -> Result<(), String> {
        self.require(Permission::ClearSystemLogs, "clear_system_logs")?;
        let source = self
            .sources
            .iter()
            .find(|s| s.id == source_id)
            .cloned()
            .ok_or_else(|| format!("unknown source {source_id:?}"))?;
        let result = request_clear_system_logs(&source, confirmed);
        self.record(
            "clear_system_logs",
            format!("{source_id}: gated refusal"),
            false,
        );
        result
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    pub fn audit_text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        if self.audit_dropped > 0 {
            lines.push(format!(
                "# {} older audit entries dropped (retention cap)",
                self.audit_dropped
            ));
        }
        lines.extend(self.audit.iter().map(|a| {
            format!(
                "#{} {} {} {}",
                a.seq,
                if a.allowed { "ALLOW" } else { "DENY " },
                a.action,
                a.detail
            )
        }));
        lines.join("\n")
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Saved-view summaries (name + filter shape).
    pub fn list_views(&mut self) -> Result<Vec<String>, String> {
        self.require(Permission::ReadLogs, "list_views")?;
        let out: Vec<String> = self.views.iter().map(|v| v.summary()).collect();
        self.record("list_views", format!("{} views", out.len()), true);
        Ok(out)
    }

    /// Save/replace a named view; persists to the default views
    /// file when one is resolvable. Viewer state only.
    pub fn save_view(&mut self, view: SavedView) -> Result<(), String> {
        self.require(Permission::ClearView, "save_view")?;
        let name = view.name.clone();
        upsert_view(&mut self.views, view).map_err(|e| {
            self.record("save_view", e.clone(), false);
            e
        })?;
        if let Some(path) = default_views_path() {
            save_views(&path, &self.views).map_err(|e| {
                self.record("save_view", e.clone(), false);
                e
            })?;
        }
        self.record("save_view", format!("saved view {name:?}"), true);
        Ok(())
    }

    pub fn delete_view(&mut self, name: &str) -> Result<bool, String> {
        self.require(Permission::ClearView, "delete_view")?;
        let removed = delete_view(&mut self.views, name);
        if removed {
            if let Some(path) = default_views_path() {
                let _ = save_views(&path, &self.views);
            }
        }
        self.record("delete_view", format!("{name:?} removed={removed}"), true);
        Ok(removed)
    }

    /// Apply a saved view: returns its filter+sort and loads its
    /// source when one is named and known.
    pub fn apply_view(&mut self, name: &str, limit: usize) -> Result<(Filter, EventSort), String> {
        self.require(Permission::ReadLogs, "apply_view")?;
        let view = self
            .views
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name.trim()))
            .cloned()
            .ok_or_else(|| {
                let msg = format!("unknown saved view {name:?}");
                self.record("apply_view", msg.clone(), false);
                msg
            })?;
        if let Some(src) = &view.source {
            if self.sources.iter().any(|s| &s.id == src) {
                self.load(src, limit)?;
            }
        }
        self.record("apply_view", format!("applied {:?}", view.name), true);
        Ok((view.filter, view.sort))
    }

    /// Accessibility description of the current loaded view.
    pub fn describe(
        &mut self,
        filter: &Filter,
        current_source: &str,
    ) -> Result<Vec<String>, String> {
        self.require(Permission::ReadLogs, "describe")?;
        let visible = query_events(&self.events, filter);
        let counts = level_counts(&self.events);
        let nodes = describe_view(
            &self.sources,
            current_source,
            |l| filter.levels.contains(l),
            &counts,
            &filter.query,
            &visible,
            visible.first().map(|e| e.id),
        );
        self.record("describe", format!("{} nodes", nodes.len()), true);
        Ok(nodes.iter().map(|n| n.describe()).collect())
    }
}

// ---------- sample data (explicit preview only) ----------

pub fn sample_source() -> Source {
    Source::new(
        "sample",
        "Sample data",
        SourceKind::Sample,
        "preview only, not this machine",
    )
}

/// Clearly-labelled sample events for `--sample` visual QA and
/// demos. Never mixed with real sources and never the default.
pub fn sample_events() -> Vec<Event> {
    // (time, level, provider, pid, message) — newest last in list
    // order is oldest-first here; the UI sorts newest first.
    let rows: &[(&str, Level, &str, Option<u32>, &str)] = &[
        (
            "2026-12-15 08:02:11",
            Level::Info,
            "systemd",
            Some(1),
            "Started Daily apt download activities.",
        ),
        (
            "2026-12-15 08:02:14",
            Level::Info,
            "NetworkManager",
            Some(812),
            "device (wlan0): state change: activated -> deactivating (reason 'user-requested')",
        ),
        (
            "2026-12-15 08:02:19",
            Level::Info,
            "NetworkManager",
            Some(812),
            "device (eth0): Activation: successful, device activated.",
        ),
        (
            "2026-12-15 08:03:02",
            Level::Debug,
            "crabbyfiles",
            Some(4211),
            "indexer: scanned 12,408 entries in 38 ms (warm cache)",
        ),
        (
            "2026-12-15 08:04:47",
            Level::Warn,
            "kernel",
            None,
            "thermal thermal_zone0: temperature above threshold, cpu clock throttled",
        ),
        (
            "2026-12-15 08:05:31",
            Level::Info,
            "sshd",
            Some(1933),
            "Accepted publickey for user from 192.168.1.24 port 51234 ssh2",
        ),
        (
            "2026-12-15 08:06:08",
            Level::Warn,
            "sshd",
            Some(1934),
            "Failed password for invalid user admin from 203.0.113.9 port 40211 ssh2",
        ),
        (
            "2026-12-15 08:06:11",
            Level::Warn,
            "sshd",
            Some(1934),
            "Failed password for invalid user admin from 203.0.113.9 port 40217 ssh2",
        ),
        (
            "2026-12-15 08:06:12",
            Level::Error,
            "sshd",
            Some(1934),
            "error: maximum authentication attempts exceeded for invalid user admin",
        ),
        (
            "2026-12-15 08:07:40",
            Level::Info,
            "systemd",
            Some(1),
            "Started CrabbyFiles nearby sharing service.",
        ),
        (
            "2026-12-15 08:09:15",
            Level::Info,
            "crabbyfiles",
            Some(4211),
            "nearby: discovered 2 devices, pairing verified by PIN",
        ),
        (
            "2026-12-15 08:11:03",
            Level::Error,
            "backup.service",
            Some(2210),
            "Failed to start Nightly backup: exit code 2, destination unreachable",
        ),
        (
            "2026-12-15 08:11:03",
            Level::Warn,
            "backup.service",
            Some(2210),
            "backup.service: scheduled restart in 5 min (restart counter 1)",
        ),
        (
            "2026-12-15 08:16:22",
            Level::Info,
            "backup.service",
            Some(2388),
            "Backup completed: 1,204 files, 812 MiB, checksum verified",
        ),
        (
            "2026-12-15 08:18:54",
            Level::Info,
            "kernel",
            None,
            "usb 1-2: new high-speed USB device number 7 using xhci_hcd",
        ),
        (
            "2026-12-15 08:19:01",
            Level::Info,
            "udisksd",
            Some(990),
            "Mounted /dev/sdb1 at /media/user/BACKUP on behalf of uid 1000",
        ),
        (
            "2026-12-15 08:21:37",
            Level::Warn,
            "systemd",
            Some(1),
            "crabby-terminal.service: Main process exited, code=exited, status=1/FAILURE",
        ),
        (
            "2026-12-15 08:21:38",
            Level::Info,
            "systemd",
            Some(1),
            "crabby-terminal.service: Scheduled restart job, restart counter is at 1.",
        ),
        (
            "2026-12-15 08:24:10",
            Level::Critical,
            "kernel",
            None,
            "Out of memory: Killed process 5120 (renderer) total-vm: 4.1 GiB",
        ),
        (
            "2026-12-15 08:24:12",
            Level::Error,
            "crabbyfiles",
            Some(4211),
            "preview worker exited unexpectedly; restarted without data loss",
        ),
        (
            "2026-12-15 08:25:44",
            Level::Info,
            "systemd",
            Some(1),
            "Reached target Graphical Interface.",
        ),
        (
            "2026-12-15 08:27:19",
            Level::Debug,
            "NetworkManager",
            Some(812),
            "dhcp4 (eth0): lease renewed, address 192.168.1.40/24",
        ),
        (
            "2026-12-15 08:29:03",
            Level::Warn,
            "smartd",
            Some(701),
            "Device: /dev/nvme0, temperature 71 Celsius, above warning threshold",
        ),
        (
            "2026-12-15 08:31:56",
            Level::Info,
            "crabby-eventviewer",
            Some(6001),
            "Loaded 2,000 events from System journal in 41 ms",
        ),
        (
            "2026-12-15 08:33:20",
            Level::Info,
            "systemd",
            Some(1),
            "Started Cleanup of Temporary Directories.",
        ),
        (
            "2026-12-15 08:35:02",
            Level::Error,
            "cups",
            Some(1105),
            "Unable to contact printer \"office\" - the printer is not responding",
        ),
        (
            "2026-12-15 08:36:41",
            Level::Info,
            "cups",
            Some(1105),
            "Printer \"office\" is now reachable; queued job printed",
        ),
        (
            "2026-12-15 08:38:15",
            Level::Info,
            "systemd",
            Some(1),
            "Finished Daily man-db regeneration.",
        ),
    ];
    rows.iter()
        .enumerate()
        .map(|(i, (time, level, provider, pid, message))| Event {
            id: i as u64,
            time: time.to_string(),
            sort_key: 1_797_320_000 + i as i64 * 97,
            level: *level,
            source: "sample".into(),
            provider: provider.to_string(),
            pid: *pid,
            message: message.to_string(),
            raw: format!("{time} {provider}: {message}"),
        })
        .collect()
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && (*c as u32 & 0xffff) < 0xfffe
                && !matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        })
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let (stdout, t1) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, t2) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--sample=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub help: bool,
    pub sample: bool,
    pub list_sources: bool,
    pub source: Option<String>,
    pub query: String,
    pub min_level: Option<Level>,
    pub export: Option<ExportFormat>,
    pub out: Option<String>,
    pub limit: usize,
    pub locale: Option<Locale>,
    pub view: Option<String>,
    pub list_views: bool,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args {
        limit: 2000,
        ..Default::default()
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--sample" => "--sample",
            "--list-sources" => "--list-sources",
            "--list-views" => "--list-views",
            "--view" => "--view",
            "--locale" => "--locale",
            "--theme" => "--theme",
            "--render" => "--render",
            "--source" => "--source",
            "--query" => "--query",
            "--level" => "--level",
            "--export" => "--export",
            "--out" => "--out",
            "--limit" => "--limit",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--sample" => {
                no_value(&inline, "--sample")?;
                a.sample = true;
            }
            "--list-sources" => {
                no_value(&inline, "--list-sources")?;
                a.list_sources = true;
            }
            "--list-views" => {
                no_value(&inline, "--list-views")?;
                a.list_views = true;
            }
            "--view" => a.view = Some(take_value(inline, &mut it, "--view")?),
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale =
                    Some(Locale::parse(&v).ok_or(format!("unknown locale {v:?} (en|fr|de|es)"))?);
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--source" => a.source = Some(take_value(inline, &mut it, "--source")?),
            "--query" => a.query = take_value(inline, &mut it, "--query")?,
            "--level" => {
                let v = take_value(inline, &mut it, "--level")?;
                a.min_level = Some(Level::parse(&v).ok_or(format!("unknown level {v:?}"))?);
            }
            "--export" => {
                let v = take_value(inline, &mut it, "--export")?;
                a.export =
                    Some(ExportFormat::parse(&v).ok_or(format!("unknown export format {v:?}"))?);
            }
            "--out" => a.out = Some(take_value(inline, &mut it, "--out")?),
            "--limit" => {
                let v = take_value(inline, &mut it, "--limit")?;
                a.limit = v
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0 && *n <= 1_000_000)
                    .ok_or(format!("invalid --limit {v:?}"))?;
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Event Viewer - system logs on the Crabby UI engine

Usage: crabby-eventviewer [--theme light|dark|glass] [--render out.png]
                          [--once] [--list-sources] [--source <id>]
                          [--query <text>] [--level <level>]
                          [--export text|csv|json] [--out <path>]
                          [--limit <n>] [--sample]

  --theme <name>   Start in Light, Dark or Glass (default: glass;
                   env CRABBY_EV_THEME works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_EV_RENDER works too)
  --once           Print matching events to stdout and exit
  --list-sources   List discovered log sources and exit
  --source <id>    Source id from --list-sources (default: journal
                   when available, else the first readable source)
  --query <text>   Only events matching this text
  --level <level>  Minimum level: debug|info|warning|error|critical
  --export <fmt>   Export matching events (with --once) as
                   text, csv or json; --out writes to a new
                   owner-only file and refuses to overwrite an
                   existing path (including a symlink)
  --limit <n>      Most recent events to load (default 2000)
  --locale <code>  UI language: en|fr|de|es (env CRABBY_EV_LOCALE)
  --view <name>    Apply a saved view (see --list-views)
  --list-views     List saved views and exit
  --sample         Preview with clearly labelled sample data
                   (visual QA / demos; never the default)
  --help           This text

In the window: click a source, toggle levels, type to search,
Up/Down select, Ctrl+E export, F5 refresh. Clearing only ever
clears the in-memory view, after confirmation; system logs are
never truncated.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using
/// stored (uncompressed) zlib blocks. Larger than a compressed
/// PNG but dependency-free and readable by every decoder; this is
/// for headless screenshots, not shipped assets.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut raw = Vec::with_capacity(h * (1 + w * 3));
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(if chunks.peek().is_none() { 1 } else { 0 });
        zlib.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        zlib.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_from_priority_and_names() {
        assert_eq!(Level::from_syslog_priority(0), Level::Critical);
        assert_eq!(Level::from_syslog_priority(3), Level::Error);
        assert_eq!(Level::from_syslog_priority(4), Level::Warn);
        assert_eq!(Level::from_syslog_priority(6), Level::Info);
        assert_eq!(Level::from_syslog_priority(7), Level::Debug);
        assert_eq!(Level::parse("warning"), Some(Level::Warn));
        assert_eq!(Level::parse("nope"), None);
        let s = LevelSet::at_least(Level::Warn);
        assert!(!s.contains(Level::Info) && s.contains(Level::Critical));
        let mut t = LevelSet::all();
        t.toggle(Level::Debug);
        assert!(!t.contains(Level::Debug) && !t.is_all());
    }

    #[test]
    fn infer_level_keywords() {
        assert_eq!(infer_level("kernel panic - not syncing"), Level::Critical);
        assert_eq!(infer_level("Failed to start backup.service"), Level::Error);
        assert_eq!(infer_level("connection timeout, retrying"), Level::Warn);
        assert_eq!(infer_level("Started Daily Cleanup."), Level::Info);
        assert_eq!(infer_level("debug: cache warm"), Level::Debug);
    }

    #[test]
    fn epoch_formatting() {
        assert_eq!(format_epoch_utc(0), "1970-01-01 00:00:00 UTC");
        // 2026-12-15 21:33:33 UTC
        assert_eq!(format_epoch_utc(1_797_370_413), "2026-12-15 21:33:33 UTC");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn journal_json_parse() {
        let text = concat!(
            r#"{"__REALTIME_TIMESTAMP":"1797370413000000","PRIORITY":"6","_SYSTEMD_UNIT":"systemd-journald.service","_PID":"1","MESSAGE":"Started Journal Service."}"#,
            "\n",
            r#"{"__REALTIME_TIMESTAMP":"1797370414000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"1934","MESSAGE":"error: \"auth\" failed\nsecond line"}"#,
            "\n",
            r#"{"PRIORITY":"4","_COMM":"kernel","MESSAGE":[119,97,114,110,105,110,103]}"#,
            "\nnot json\n",
        );
        let events = parse_journal_json(text, "journal");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].provider, "systemd-journald.service");
        assert_eq!(events[0].pid, Some(1));
        assert_eq!(events[0].level, Level::Info);
        assert_eq!(events[0].time, "2026-12-15 21:33:33 UTC");
        assert_eq!(events[1].level, Level::Error);
        assert_eq!(events[1].message, "error: \"auth\" failed\nsecond line");
        assert_eq!(events[2].level, Level::Warn);
        assert_eq!(events[2].message, "warning", "byte-array MESSAGE decoded");
        assert_eq!(events[2].provider, "kernel");
    }

    #[test]
    fn syslog_classic_iso_and_fallback() {
        let e = parse_syslog_line(
            "Dec 15 21:33:33 myhost sshd[1934]: Accepted publickey for user",
            "file:/var/log/auth.log",
            0,
        );
        assert_eq!(e.provider, "sshd");
        assert_eq!(e.pid, Some(1934));
        assert_eq!(e.message, "Accepted publickey for user");
        assert_eq!(e.time, "Dec 15 21:33:33");

        let padded = parse_syslog_line(
            "Dec  5 08:02:11 myhost cron: job finished",
            "file:/var/log/syslog",
            1,
        );
        assert_eq!(padded.provider, "cron");
        assert_eq!(padded.message, "job finished");

        let iso = parse_syslog_line(
            "2026-12-15T21:33:33.123+00:00 myhost systemd[1]: Started Cleanup.",
            "file:/var/log/syslog",
            2,
        );
        assert_eq!(iso.provider, "systemd");
        assert_eq!(iso.pid, Some(1));
        assert_eq!(iso.time, "2026-12-15 21:33:33");
        assert!(iso.sort_key > e.sort_key || iso.sort_key != e.sort_key);

        let plain = parse_syslog_line("something failed badly", "file:/x", 3);
        assert_eq!(plain.level, Level::Error);
        assert_eq!(plain.message, "something failed badly");
        assert!(plain.provider.is_empty());
    }

    #[test]
    fn proof116_syslog_pid_canonical() {
        for bad in [
            "Dec 15 21:33:33 myhost sshd[+1934]: Accepted",
            "Dec 15 21:33:33 myhost sshd[01934]: Accepted",
            "Dec 15 21:33:33 myhost sshd[1934]]: Accepted",
            "Dec 15 21:33:33 myhost sshd[1934: Accepted",
            "Dec 15 21:33:33 myhost [1934]: Accepted",
        ] {
            let e = parse_syslog_line(bad, "file:/x", 0);
            assert_eq!(e.pid, None, "{bad}");
        }
        let ok = parse_syslog_line("Dec 15 21:33:33 myhost sshd[1934]: Accepted", "file:/x", 0);
        assert_eq!(ok.pid, Some(1934));
        assert_eq!(ok.provider, "sshd");
    }

    #[test]
    fn dmesg_parse() {
        let events = parse_dmesg(
            "[    0.000000] Linux version 6.8.0\n[  123.456789] usb 1-2: new device\n[Tue Dec 15 21:33:33 2026] thermal: warning threshold\nplain line\n",
            "dmesg",
        );
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].provider, "kernel");
        assert_eq!(events[1].time, "+123.5s since boot");
        assert_eq!(events[2].level, Level::Warn);
        assert_eq!(events[3].message, "plain line");
    }

    #[test]
    fn filter_query_and_counts() {
        let events = sample_events();
        let all = query_events(&events, &Filter::default());
        assert_eq!(all.len(), events.len());
        assert!(
            all[0].sort_key >= all[all.len() - 1].sort_key,
            "newest first"
        );

        let errors = Filter {
            levels: LevelSet::at_least(Level::Error),
            ..Default::default()
        };
        let rows = query_events(&events, &errors);
        assert!(rows.iter().all(|e| e.level >= Level::Error));
        assert!(rows.len() >= 4);

        let q = Filter {
            query: "SSHD".into(),
            ..Default::default()
        };
        assert_eq!(query_events(&events, &q).len(), 4);

        let counts = level_counts(&events);
        assert_eq!(counts.iter().map(|(_, n)| n).sum::<usize>(), events.len());
        assert!(counts[3].1 >= 3, "sample has errors: {counts:?}");
    }

    #[test]
    fn export_formats_escape() {
        let mut e = sample_events().remove(0);
        e.message = "a, \"quoted\"\nline".into();
        let rows = vec![&e];
        let csv = export_events(&rows, ExportFormat::Csv);
        assert!(csv.starts_with("time,level,source,provider,pid,message\n"));
        assert!(csv.contains("\"a, \"\"quoted\"\"\nline\""), "{csv}");
        let json = export_events(&rows, ExportFormat::Json);
        assert!(json.contains("\\\"quoted\\\"\\nline"), "{json}");
        assert!(json.starts_with("[\n") && json.ends_with("]\n"));
        let text = export_events(&rows, ExportFormat::Text);
        assert!(text.contains("[Info] systemd[1]:"), "{text}");
        assert_eq!(export_events(&[], ExportFormat::Text), "");
        assert_eq!(ExportFormat::parse("JSON"), Some(ExportFormat::Json));
        // Formula injection: attacker-controlled log text.
        e.message = "=cmd|calc".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(csv.contains("'=cmd|calc"), "{csv}");
        // Whitespace-prefixed formulas: importers that trim
        // leading space/tab/CR must still see inert text, and
        // the field stays quoted so the whitespace survives.
        for evil in [" =cmd", "\t=cmd", "\r=cmd", "  @SUM(A1)", "\t+2+2"] {
            e.message = evil.into();
            let csv = export_events(&[&e], ExportFormat::Csv);
            assert!(csv.contains(&format!("\"'{evil}\"")), "{evil:?} in {csv:?}");
        }
        // Embedded CR is quoted, never a bare record split.
        e.message = "a\rb".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(csv.contains("\"a\rb\""), "{csv:?}");
    }

    #[test]
    fn clear_is_gated() {
        let mut events = sample_events();
        assert!(clear_view(&mut events, false).is_err());
        assert!(!events.is_empty(), "unconfirmed clear changed nothing");
        let n = clear_view(&mut events, true).unwrap();
        assert!(n > 0 && events.is_empty());

        let src = Source::new(
            "journal",
            "System journal",
            SourceKind::Journal,
            "journalctl",
        );
        let err = request_clear_system_logs(&src, true).unwrap_err();
        assert!(err.contains("never truncates system logs"), "{err}");
    }

    #[test]
    fn agent_api_permissions_and_audit() {
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs],
            vec![sample_source()],
            sample_events(),
        );
        assert_eq!(api.list_sources().unwrap().len(), 1);
        let rows = api
            .query(
                &Filter {
                    levels: LevelSet::at_least(Level::Warn),
                    ..Default::default()
                },
                5,
            )
            .unwrap();
        assert_eq!(rows.len(), 5);
        // No ExportLogs / ClearView permission: denied and audited.
        assert!(api.export(ExportFormat::Csv, &Filter::default()).is_err());
        assert!(api.clear_view(true).is_err());
        assert!(api.clear_system_logs("sample", true).is_err());
        let audit = api.audit_text();
        assert!(audit.contains("ALLOW list_sources"), "{audit}");
        assert!(audit.contains("DENY  export"), "{audit}");
        assert!(audit.contains("DENY  clear_system_logs"), "{audit}");
        assert_eq!(api.audit_log().len(), 5);
        // Query text itself is never written to the audit log.
        let _ = api.query(
            &Filter {
                query: "hunter2-secret".into(),
                ..Default::default()
            },
            5,
        );
        assert!(!api.audit_text().contains("hunter2-secret"));

        // With permissions, export + clear work; system clear still gated.
        let mut api = AgentApi::with_data(
            vec![
                Permission::ReadLogs,
                Permission::ExportLogs,
                Permission::ClearView,
                Permission::ClearSystemLogs,
            ],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api
            .export(ExportFormat::Json, &Filter::default())
            .unwrap()
            .contains("\"level\""));
        assert!(api.clear_system_logs("sample", true).is_err());
        assert!(
            api.clear_view(false).is_err(),
            "confirmation still required"
        );
        assert!(api.clear_view(true).unwrap() > 0);
        assert!(api.events().is_empty());
        assert!(api.load("nope", 10).is_err());
    }

    #[test]
    fn log_file_discovery_skips_rotated_and_binary() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "syslog",
            "auth.log",
            "syslog.1",
            "syslog.gz",
            "wtmp",
            "kern.log.2",
        ] {
            std::fs::write(dir.join(name), "Dec 15 21:33:33 host cron: hi\n").unwrap();
        }
        let sources = discover_log_files(&dir);
        let labels: Vec<&str> = sources.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, vec!["auth.log", "syslog"]);
        let events = load_source(&sources[1], 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].provider, "cron");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_source_is_honest() {
        let mut s = Source::new(
            "win:System",
            "System log",
            SourceKind::WindowsEventLog,
            "channel",
        );
        s.available = false;
        s.note = "Stub: needs wevtapi".into();
        assert_eq!(load_source(&s, 10).unwrap_err(), "Stub: needs wevtapi");
    }

    #[test]
    fn args_parse() {
        let a = parse_args(
            [
                "--theme=dark",
                "--once",
                "--query",
                "sshd",
                "--level",
                "warning",
                "--export",
                "csv",
                "--limit=50",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once);
        assert_eq!(a.query, "sshd");
        assert_eq!(a.min_level, Some(Level::Warn));
        assert_eq!(a.export, Some(ExportFormat::Csv));
        assert_eq!(a.limit, 50);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--level", "loud"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--limit", "0"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn png_encoder_structure() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_discovery_smoke() {
        let sources = discover_sources();
        assert!(!sources.is_empty());
        // Whatever is available must either load or explain itself.
        for s in sources.iter().filter(|s| s.available) {
            match load_source(s, 5) {
                Ok(_) => {}
                Err(e) => assert!(!e.is_empty(), "{} failed silently", s.id),
            }
        }
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut api = AgentApi::with_data(vec![], vec![], vec![]);
        let long = "z".repeat(5000);
        for _ in 0..(AUDIT_CAP + 4) {
            api.record("act", long.clone(), true);
        }
        assert_eq!(api.audit_log().len(), AUDIT_CAP);
        assert_eq!(api.audit_dropped(), 4);
        assert_eq!(api.audit_log()[0].seq, 5);
        assert_eq!(api.audit_log().last().unwrap().seq, (AUDIT_CAP + 4) as u64);
        assert!(api.audit_log()[0].detail.chars().count() <= AUDIT_FIELD_CAP);
        assert!(api.audit_text().contains("4 older audit entries dropped"));
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    #[test]
    fn civil_from_days_clamped() {
        assert_eq!(super::civil_from_days(i64::MAX), (9999, 12, 31));
        assert_eq!(super::civil_from_days(i64::MIN), (0, 1, 1));
        assert!(super::format_epoch_utc(i64::MAX).starts_with("9999-12-31"));
    }
    #[test]
    fn proof38_journal_json_strict_escapes_and_numbers() {
        // Invalid escape is not identity-laundered; lone surrogate does
        // not eat following text.
        let e = super::parse_journal_json(r#"{"MESSAGE":"a\qb"}"#, "j");
        assert_eq!(e[0].message, "a\u{fffd}b");
        let e = super::parse_journal_json(r#"{"MESSAGE":"\ud83dhello!"}"#, "j");
        assert_eq!(e[0].message, "\u{fffd}hello!");
        let e = super::parse_journal_json(r#"{"MESSAGE":"\ud83d\ude00"}"#, "j");
        assert_eq!(e[0].message, "\u{1f600}");
        // Non-canonical priority/pid/timestamp fall back, never parse.
        let e = super::parse_journal_json(
            r#"{"PRIORITY":"+3","_PID":"001","__REALTIME_TIMESTAMP":"+1797370413000000","MESSAGE":"x"}"#,
            "j",
        );
        assert_eq!(e[0].level, super::Level::Info);
        assert_eq!(e[0].pid, None);
        assert_eq!(e[0].time, "");
        assert_eq!(super::sanitize_untrusted("a\u{200b}b\u{2060}c", 99), "abc");
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_syslog_time_strict() {
        // Invalid ISO date/time must fall back, not mint a sort key.
        let e = parse_syslog_line("2026-99-99T21:33:33 host unit: boom error", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("2026-12-15T-1:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("Dec 99 21:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("Feb 30 21:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
    }
    #[test]
    fn proof55_dmesg_and_journal_strict() {
        for bad in ["[NaN] boom", "[inf] boom", "[-5.0] boom", "[1e30] boom"] {
            let ev = parse_dmesg(bad, "k");
            assert_eq!(ev[0].sort_key, 0, "{bad}");
            assert!(!ev[0].time.contains("since boot"), "{bad} {}", ev[0].time);
        }
        // Duplicate PRIORITY: first (spoofed low) must not win over real.
        let line = "{\"MESSAGE\":\"m\",\"PRIORITY\":\"6\",\"PRIORITY\":\"0\"}";
        let ev = parse_journal_json(line, "j");
        assert_eq!(ev[0].level, Level::Info);
        // Byte-array MESSAGE with invalid entries must not silently drop bytes into a clean message.
        let line = "{\"MESSAGE\":[104,999,105],\"PRIORITY\":\"6\"}";
        let ev = parse_journal_json(line, "j");
        assert_ne!(ev[0].message, "hi");
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    #[test]
    fn proof90_sanitize_and_iso_offset_strict() {
        assert_eq!(
            sanitize_untrusted(
                "a\u{034f}b\u{17b4}c\u{2061}d\u{2800}e\u{fe0f}f\u{e0100}g",
                99
            ),
            "abcdefg"
        );
        assert!(winmac::parse_iso8601_epoch("2026-12-15T21:33:33+14:00").is_some());
        assert!(winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:00").is_some());
        assert_eq!(
            winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:01"),
            None
        );
        assert_eq!(
            winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:59"),
            None
        );
    }
    #[test]
    fn proof90_saved_view_no_silent_repair() {
        use saved_views::{parse_views, SavedView, MAX_FIELD};
        assert!(SavedView::new(
            "Ok",
            Some("s".repeat(MAX_FIELD + 1)),
            Filter::default(),
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "bad\u{034f}name",
            None,
            Filter::default(),
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "Ok",
            None,
            Filter {
                from_key: Some(10),
                to_key: Some(9),
                ..Default::default()
            },
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "Ok",
            None,
            Filter {
                levels: LevelSet(32),
                ..Default::default()
            },
            analytics::EventSort::Newest
        )
        .is_err());
        let (views, skipped) = parse_views("[view]\nname=Ok\nlevels=99\n");
        assert!(views.is_empty() && skipped == 1, "{views:?} {skipped}");
    }
    #[test]
    fn proof90_csv_import_bounds() {
        let hdr = "time,level,source,provider,pid,message\n";
        let big = format!("{hdr}t,Info,s,p,5,{}\n", "x".repeat(70_000));
        assert!(retention::import_events_csv(&big).is_err());
        assert!(retention::import_events_csv(&format!("{hdr}t,Info,s,p,5,ok\n")).is_ok());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab", "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_journal_exact_line_and_raw_literals() {
        // Padded / CRLF journal lines are not exporter output (mac parity).
        assert!(parse_journal_json(" {\"MESSAGE\":\"hi\"}\n", "j").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"hi\"} \n", "j").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"hi\"}\r\n", "j").is_empty());
        assert_eq!(parse_journal_json("{\"MESSAGE\":\"hi\"}\n", "j").len(), 1);
        // Malformed raw literals mint no message identity.
        for v in ["truely", "01", "+1", "1.", ".5", "NaN", "undefined"] {
            let ev = parse_journal_json(&format!("{{\"MESSAGE\":{v}}}\n"), "j");
            assert!(ev.iter().all(|e| e.message.is_empty()), "{v}: {ev:?}");
        }
        // Canonical raw number still reads.
        let ev = parse_journal_json("{\"MESSAGE\":42}\n", "j");
        assert_eq!(ev[0].message, "42");
    }
    #[test]
    fn proof150_json_bracket_mismatch_mints_nothing() {
        // Mismatched nested brackets are malformed JSON, not a value.
        for line in [
            "{\"MESSAGE\":\"hi\",\"X\":[}]}\n",
            "{\"MESSAGE\":\"hi\",\"X\":{]}\n",
            "{\"X\":[}],\"MESSAGE\":\"hi\"}\n",
        ] {
            let ev = parse_journal_json(line, "j");
            assert!(ev.iter().all(|e| e.message.is_empty()), "{line}: {ev:?}");
            let ev =
                crate::winmac::parse_mac_log_ndjson(&line.replace("MESSAGE", "eventMessage"), "m");
            assert!(
                ev.iter().all(|e| e.message.is_empty()),
                "mac {line}: {ev:?}"
            );
        }
    }
}
