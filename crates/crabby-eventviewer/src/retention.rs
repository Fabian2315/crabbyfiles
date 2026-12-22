//! Retention/rotation for the in-memory event list, import of
//! previously exported CSV/JSON, and small aggregate views
//! (per-provider/source counts, time histogram).
//!
//! Honesty notes: retention here only prunes Crabby's own in-memory
//! copy. It never truncates, rotates or deletes operating-system
//! logs — that stays with the platform tooling (see
//! [`crate::request_clear_system_logs`], which refuses). Imported
//! events are marked with source `imported` unless the file carries
//! its own source column, so they are never mistaken for live logs.

use std::collections::HashMap;

use crate::{Event, Level};

// ------------------------------------------------------------ retention

/// In-memory retention policy. `None` fields disable that rule.
/// Events at or above `keep_at_least` are protected: age/count
/// pruning never removes them (a flood of Info must not evict the
/// one Critical that explains an outage).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub max_events: Option<usize>,
    /// Maximum age in sort-key units (epoch seconds for journal /
    /// exported events). Events with `sort_key <= 0` have no known
    /// time and are never age-pruned.
    pub max_age_secs: Option<i64>,
    pub keep_at_least: Option<Level>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_by_age: usize,
    pub removed_by_count: usize,
    pub kept: usize,
    pub kept_protected: usize,
}

impl RetentionPolicy {
    fn protected(&self, e: &Event) -> bool {
        self.keep_at_least.is_some_and(|min| e.level >= min)
    }

    /// Prune `events` in place relative to `now_key` (same units as
    /// [`Event::sort_key`]). Age pruning runs first, then the count
    /// cap removes oldest unprotected events until the unprotected
    /// remainder fits; protected events may keep the total above
    /// `max_events`, which the report makes visible.
    pub fn prune(&self, events: &mut Vec<Event>, now_key: i64) -> PruneReport {
        let mut report = PruneReport::default();
        // A negative max age is a broken policy, not "prune
        // everything": the age rule simply does not run.
        if let Some(max_age) = self.max_age_secs.filter(|a| *a >= 0) {
            let cutoff = now_key.saturating_sub(max_age);
            let before = events.len();
            events.retain(|e| self.protected(e) || e.sort_key <= 0 || e.sort_key >= cutoff);
            report.removed_by_age = before - events.len();
        }
        if let Some(max) = self.max_events {
            // Oldest unprotected first (sort_key, then load id).
            let mut unprotected: Vec<usize> = events
                .iter()
                .enumerate()
                .filter(|(_, e)| !self.protected(e))
                .map(|(i, _)| i)
                .collect();
            let protected_count = events.len() - unprotected.len();
            let allowed_unprotected = max.saturating_sub(protected_count);
            if unprotected.len() > allowed_unprotected {
                unprotected.sort_by_key(|&i| (events[i].sort_key, events[i].id));
                let remove_count = unprotected.len() - allowed_unprotected;
                let remove: std::collections::HashSet<usize> =
                    unprotected.into_iter().take(remove_count).collect();
                let mut idx = 0usize;
                events.retain(|_| {
                    let keep = !remove.contains(&idx);
                    idx += 1;
                    keep
                });
                report.removed_by_count = remove_count;
            }
        }
        report.kept = events.len();
        report.kept_protected = events.iter().filter(|e| self.protected(e)).count();
        report
    }
}

// ------------------------------------------------------------ aggregates

fn counts_by<'a>(events: &'a [Event], key: impl Fn(&'a Event) -> &'a str) -> Vec<(String, usize)> {
    let mut map: HashMap<&str, usize> = HashMap::new();
    for e in events {
        *map.entry(key(e)).or_default() += 1;
    }
    let mut out: Vec<(String, usize)> = map.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// Event counts per provider, busiest first (ties alphabetical).
pub fn provider_counts(events: &[Event]) -> Vec<(String, usize)> {
    counts_by(events, |e| {
        if e.provider.is_empty() {
            "(unknown)"
        } else {
            &e.provider
        }
    })
}

/// Event counts per source id, busiest first.
pub fn source_counts(events: &[Event]) -> Vec<(String, usize)> {
    counts_by(events, |e| &e.source)
}

/// Histogram of event counts in fixed-width time buckets
/// (`bucket_secs` in sort-key units), oldest bucket first.
/// Events without a known time (`sort_key <= 0`) are excluded and
/// counted in the returned second value so nothing vanishes quietly.
pub fn time_histogram(events: &[Event], bucket_secs: i64) -> (Vec<(i64, usize)>, usize) {
    // A non-positive width has no honest buckets; silently using
    // 1-second buckets would fabricate a histogram. Everything
    // is reported excluded instead.
    if bucket_secs <= 0 {
        return (Vec::new(), events.len());
    }
    let width = bucket_secs;
    let mut map: HashMap<i64, usize> = HashMap::new();
    let mut untimed = 0usize;
    for e in events {
        if e.sort_key <= 0 {
            untimed += 1;
            continue;
        }
        let bucket = e.sort_key.div_euclid(width) * width;
        *map.entry(bucket).or_default() += 1;
    }
    let mut out: Vec<(i64, usize)> = map.into_iter().collect();
    out.sort_unstable();
    (out, untimed)
}

/// Imported fields are display data from an untrusted file:
/// control/format characters (bidi overrides, zero-width, ESC)
/// in time/source/provider, or anywhere but message newlines/
/// tabs, refuse the row instead of spoofing the viewer.
fn clean_import_field(s: &str, message: bool) -> bool {
    if !message && s.trim() != s {
        return false;
    }
    let stripped: String = s
        .chars()
        .filter(|c| !(message && matches!(c, '\n' | '\t' | '\r')))
        .collect();
    crate::sanitize_untrusted(&stripped, stripped.chars().count()) == stripped
}

/// The exporter emits exact level labels; aliases/casing/padding
/// in an import file are not the exporter's shape.
fn exact_level(s: &str) -> Option<Level> {
    Level::ALL.into_iter().find(|l| l.label() == s)
}

// ------------------------------------------------------------ CSV import

/// Split CSV text into rows of fields (RFC 4180 quoting: `""` inside
/// a quoted field is a literal quote; quoted fields may contain
/// commas and newlines).
fn parse_csv_rows(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut after_quote = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    after_quote = true;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if !field_started && !after_quote => {
                    in_quotes = true;
                    field_started = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                    field_started = false;
                    after_quote = false;
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    field_started = false;
                    after_quote = false;
                    rows.push(std::mem::take(&mut row));
                }
                // CR is only legal as half of CRLF; a bare CR
                // inside a field is not silently deleted data.
                '\r' if chars.peek() == Some(&'\n') => {}
                _ => {
                    if after_quote || c == '\r' {
                        return Err(
                            "CSV field has data after its closing quote or a bare CR".into()
                        );
                    }
                    field.push(c);
                    field_started = true;
                }
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted CSV field".into());
    }
    if field_started || !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// Import events exported by [`crate::export_events`] with
/// [`crate::ExportFormat::Csv`] (header
/// `time,level,source,provider,pid,message`). Round-trips exactly
/// for those fields; `sort_key` is unknown for imported rows (0)
/// because the CSV carries display time only.
pub fn import_events_csv(text: &str) -> Result<Vec<Event>, String> {
    // Bounded import: an unbounded file/row/field is refused
    // whole, never partially imported into a clean-looking set.
    if text.len() > 32 * 1024 * 1024 {
        return Err("CSV import exceeds 32 MiB".into());
    }
    let rows = parse_csv_rows(text)?;
    if rows.len() > 100_001
        || rows
            .iter()
            .any(|r| r.iter().any(|f| f.chars().count() > 65_536))
    {
        return Err("CSV import exceeds row/field bounds".into());
    }
    let mut rows = rows.into_iter();
    let header = rows.next().ok_or("CSV export is empty")?;
    if header != ["time", "level", "source", "provider", "pid", "message"] {
        return Err(format!(
            "unexpected CSV header {header:?}; expected a Crabby Event Viewer export"
        ));
    }
    let mut out = Vec::new();
    for (i, row) in rows.enumerate() {
        if row.len() == 1 && row[0].is_empty() {
            continue;
        }
        if row.len() != 6 {
            return Err(format!(
                "CSV row {} has {} fields, expected 6",
                i + 2,
                row.len()
            ));
        }
        let level = exact_level(&row[1])
            .ok_or_else(|| format!("CSV row {}: unknown level '{}'", i + 2, row[1]))?;
        if !clean_import_field(&row[0], false)
            || !clean_import_field(&row[2], false)
            || !clean_import_field(&row[3], false)
            || !clean_import_field(&row[5], true)
        {
            return Err(format!(
                "CSV row {}: control/format characters in field",
                i + 2
            ));
        }
        let pid = if row[4].is_empty() {
            None
        } else {
            Some(
                crate::canonical_pid(&row[4])
                    .ok_or_else(|| format!("CSV row {}: bad pid '{}'", i + 2, row[4]))?,
            )
        };
        out.push(Event {
            id: out.len() as u64,
            time: row[0].clone(),
            sort_key: 0,
            level,
            source: if row[2].is_empty() {
                "imported".into()
            } else {
                row[2].clone()
            },
            provider: row[3].clone(),
            pid,
            message: row[5].clone(),
            raw: String::new(),
        });
    }
    Ok(out)
}

// ------------------------------------------------------------ JSON import

/// Parse one `"key": "value"` field at the cursor, handling the
/// escapes [`crate::export_events`] emits. Returns the value and
/// the remainder after the closing quote. Exact exporter shape,
/// in order: extra/reordered/duplicate fields and field-like
/// text inside earlier values cannot shadow the real field.
fn json_string_field<'a>(obj: &'a str, key: &str) -> Option<(String, &'a str)> {
    let needle = format!("\"{key}\": \"");
    let rest = obj.strip_prefix(&needle)?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &rest[i + 1..])),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                    if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            },
            c if c.is_control() => return None,
            _ => out.push(c),
        }
    }
    None
}

fn json_pid_field(obj: &str) -> Option<(Option<u32>, &str)> {
    let rest = obj.strip_prefix("\"pid\": ")?;
    // Value must end at the field boundary: 5abc, 5.5 and nullx
    // are not a pid.
    let end = rest.find(',')?;
    let value = &rest[..end];
    if value == "null" {
        return Some((None, &rest[end..]));
    }
    crate::canonical_pid(value).map(|pid| (Some(pid), &rest[end..]))
}

/// Import events exported with [`crate::ExportFormat::Json`]
/// (one object per line inside a JSON array, as emitted).
pub fn import_events_json(text: &str) -> Result<Vec<Event>, String> {
    if text.len() > 32 * 1024 * 1024 {
        return Err("JSON import exceeds 32 MiB".into());
    }
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        let line = line.strip_suffix(',').unwrap_or(line);
        if line.is_empty() || line == "[" || line == "]" {
            continue;
        }
        let bad = |what: &str| format!("JSON line {}: {what}", i + 1);
        let mut cur = line
            .strip_prefix('{')
            .ok_or_else(|| bad("not an event object"))?;
        let field = |cur: &mut &str, key: &str| -> Result<String, String> {
            let (value, rest) =
                json_string_field(cur, key).ok_or_else(|| bad(&format!("missing '{key}'")))?;
            *cur = rest
                .strip_prefix(", ")
                .ok_or_else(|| bad("field separator"))?;
            Ok(value)
        };
        let time = field(&mut cur, "time")?;
        let level_s = field(&mut cur, "level")?;
        let source = field(&mut cur, "source")?;
        let provider = field(&mut cur, "provider")?;
        let (pid, rest) = json_pid_field(cur).ok_or_else(|| bad("bad pid"))?;
        cur = rest
            .strip_prefix(", ")
            .ok_or_else(|| bad("field separator"))?;
        let (message, rest) =
            json_string_field(cur, "message").ok_or_else(|| bad("missing 'message'"))?;
        if rest != "}" {
            return Err(bad("trailing data after message"));
        }
        if [&time, &source, &provider, &message]
            .iter()
            .any(|f| f.chars().count() > 65_536)
            || out.len() >= 100_000
        {
            return Err(bad("import exceeds row/field bounds"));
        }
        let level =
            exact_level(&level_s).ok_or_else(|| bad(&format!("unknown level '{level_s}'")))?;
        if !clean_import_field(&time, false)
            || !clean_import_field(&source, false)
            || !clean_import_field(&provider, false)
            || !clean_import_field(&message, true)
        {
            return Err(bad("control/format characters in field"));
        }
        out.push(Event {
            id: out.len() as u64,
            time,
            sort_key: 0,
            level,
            source: if source.is_empty() {
                "imported".into()
            } else {
                source
            },
            provider,
            pid,
            message,
            raw: String::new(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_events, query_events, ExportFormat, Filter};

    fn ev(id: u64, sort_key: i64, level: Level, provider: &str, msg: &str) -> Event {
        Event {
            id,
            time: format!("t{sort_key}"),
            sort_key,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: Some(42),
            message: msg.into(),
            raw: String::new(),
        }
    }

    #[test]
    fn csv_round_trip_with_quoting() {
        let events = [
            ev(0, 100, Level::Info, "sshd", "accepted, ok"),
            ev(1, 200, Level::Error, "app", "said \"boom\"\nthen left"),
            ev(2, 300, Level::Critical, "", "unicode: crab \u{1f980}"),
        ];
        let refs: Vec<&Event> = events.iter().collect();
        let csv = export_events(&refs, ExportFormat::Csv);
        let back = import_events_csv(&csv).unwrap();
        assert_eq!(back.len(), 3);
        for (a, b) in events.iter().zip(&back) {
            assert_eq!(a.time, b.time);
            assert_eq!(a.level, b.level);
            assert_eq!(a.source, b.source);
            assert_eq!(a.provider, b.provider);
            assert_eq!(a.pid, b.pid);
            assert_eq!(a.message, b.message);
        }
        assert!(import_events_csv("a,b,c\n1,2,3\n").is_err());
        assert!(import_events_csv("").is_err());
    }

    #[test]
    fn json_round_trip() {
        let mut e = ev(0, 100, Level::Warn, "svc", "quote \" and \\ backslash\ttab");
        e.pid = None;
        let refs = vec![&e];
        let json = export_events(&refs, ExportFormat::Json);
        let back = import_events_json(&json).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].message, e.message);
        assert_eq!(back[0].level, Level::Warn);
        assert_eq!(back[0].pid, None);
        assert!(import_events_json("[{\"nope\": 1}]").is_err());
    }

    #[test]
    fn retention_age_count_and_protection() {
        let mut events: Vec<Event> = (0..10)
            .map(|i| ev(i, 1000 + i as i64 * 100, Level::Info, "svc", "m"))
            .collect();
        events.push(ev(99, 500, Level::Critical, "kernel", "old but critical"));
        let policy = RetentionPolicy {
            max_events: Some(4),
            max_age_secs: Some(500),
            keep_at_least: Some(Level::Error),
        };
        // now=2000, cutoff=1500: info at 1000..1400 age-pruned (5),
        // critical at 500 protected. Remaining 6 (5 info + critical),
        // cap 4 keeps critical + newest 3 info.
        let report = policy.prune(&mut events, 2000);
        assert_eq!(report.removed_by_age, 5);
        assert_eq!(report.removed_by_count, 2);
        assert_eq!(report.kept, 4);
        assert_eq!(report.kept_protected, 1);
        assert!(events.iter().any(|e| e.level == Level::Critical));
        let keys: Vec<i64> = events
            .iter()
            .filter(|e| e.level == Level::Info)
            .map(|e| e.sort_key)
            .collect();
        assert_eq!(keys, vec![1700, 1800, 1900]);
    }

    #[test]
    fn retention_noop_and_untimed_kept() {
        let mut events = vec![ev(0, 0, Level::Info, "svc", "no time")];
        let report = RetentionPolicy {
            max_events: None,
            max_age_secs: Some(1),
            keep_at_least: None,
        }
        .prune(&mut events, 1_000_000);
        assert_eq!(report.kept, 1);
        assert_eq!(report.removed_by_age, 0);
    }

    #[test]
    fn aggregates_and_histogram() {
        let events = vec![
            ev(0, 3600, Level::Info, "sshd", "a"),
            ev(1, 3700, Level::Info, "sshd", "b"),
            ev(2, 7300, Level::Error, "cron", "c"),
            ev(3, 0, Level::Info, "", "untimed"),
        ];
        assert_eq!(
            provider_counts(&events),
            vec![
                ("sshd".to_string(), 2),
                ("(unknown)".to_string(), 1),
                ("cron".to_string(), 1),
            ]
        );
        let (buckets, untimed) = time_histogram(&events, 3600);
        assert_eq!(buckets, vec![(3600, 2), (7200, 1)]);
        assert_eq!(untimed, 1);
    }

    #[test]
    fn filter_provider_time_and_multi_term() {
        let events = vec![
            ev(0, 1000, Level::Info, "sshd", "accepted password"),
            ev(1, 2000, Level::Error, "sshd", "failed password"),
            ev(2, 3000, Level::Error, "cron", "failed job"),
            ev(3, 0, Level::Error, "sshd", "failed untimed"),
        ];
        let f = Filter {
            provider: Some("SSHD".into()),
            from_key: Some(1500),
            to_key: Some(2500),
            ..Default::default()
        };
        let rows = query_events(&events, &f);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 1);
        // Multi-term: both terms must match somewhere.
        let f = Filter {
            query: "sshd failed".into(),
            ..Default::default()
        };
        assert_eq!(query_events(&events, &f).len(), 2);
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_csv_import_strict() {
        let hdr = "time,level,source,provider,pid,message\n";
        assert!(import_events_csv(&format!("{hdr}t,Info,s,p,+5,m\n")).is_err());
        assert!(import_events_csv(&format!("{hdr}t,Info,s,p,005,m\n")).is_err());
        assert!(import_events_csv(&format!("{hdr}t,Info,s,p,5,\"abc\"x\n")).is_err());
        assert!(import_events_csv(&format!("{hdr}t,Info,s,p,5,ab\rc\n")).is_err());
    }
    #[test]
    fn proof55_json_import_strict() {
        let wrap = |obj: &str| format!("[\n  {obj}\n]\n");
        let good = wrap("{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}");
        assert!(import_events_json(&good).is_ok());
        for bad in [
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5abc, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": nullx, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 005, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Critical\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}junk",
        ] {
            assert!(import_events_json(&wrap(bad)).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    fn ev(id: u64, sort_key: i64, level: Level, provider: &str, msg: &str) -> Event {
        Event {
            id,
            time: format!("t{sort_key}"),
            sort_key,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: Some(42),
            message: msg.into(),
            raw: String::new(),
        }
    }
    #[test]
    fn proof72_negative_age_and_histogram_width() {
        let mut events = vec![
            ev(0, 1000, Level::Info, "p", "m"),
            ev(1, 2000, Level::Info, "p", "m"),
        ];
        let report = RetentionPolicy {
            max_events: None,
            max_age_secs: Some(-5),
            keep_at_least: None,
        }
        .prune(&mut events, 2000);
        assert_eq!((report.removed_by_age, events.len()), (0, 2));
        for w in [0, -3600] {
            assert_eq!(time_histogram(&events, w), (Vec::new(), 2), "w={w}");
        }
    }
    #[test]
    fn proof72_import_spoof_fields_refused() {
        let hdr = "time,level,source,provider,pid,message\n";
        for row in [
            "t,err,s,p,5,m\n",
            "t, info ,s,p,5,m\n",
            "t,Info,s\u{202e},p,5,m\n",
            "t,Info,s,p,5,m\u{200b}\n",
            "t\u{7},Info,s,p,5,m\n",
        ] {
            assert!(
                import_events_csv(&format!("{hdr}{row}")).is_err(),
                "{row:?}"
            );
        }
        assert!(import_events_csv(&format!("{hdr}t,Warning,s,p,5,line1\n")).is_ok());
        let wrap = |obj: &str| format!("[\n  {obj}\n]\n");
        let good = "{\"time\": \"t\", \"level\": \"Warning\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}";
        assert!(import_events_json(&wrap(good)).is_ok());
        for bad in [
            "{\"time\": \"t\", \"level\": \"warn\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\\u0000x\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\\u202e\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}",
            "{\"time\": \"t\", \"level\": \"Info\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\", \"extra\": 1}",
            "{\"level\": \"Info\", \"time\": \"t\", \"source\": \"s\", \"provider\": \"p\", \"pid\": 5, \"message\": \"m\"}",
        ] {
            assert!(import_events_json(&wrap(bad)).is_err(), "{bad}");
        }
    }
}
