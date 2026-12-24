//! Sheets external data connections (Leap-45): recorded
//! connection kind/source/refresh/state with a refresh
//! plan and stale/broken audit, over the existing Writer
//! external-links surface. Shared by the Sheets panel,
//! the `--data-connections` CLI and the
//! `sheets.data_connections` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. Nothing is fetched
//! or contacted; credential-shaped sources are refused.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';') {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL userinfo (scheme://user:pass@host) is credential-shaped.
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16).map_err(|_| format!("bad escape %{hex} in file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "file is not UTF-8".to_string())
}
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}

pub const KINDS: [&str; 5] = ["csv", "web", "database", "workbook", "api"];
pub const REFRESHES: [&str; 5] = ["manual", "on-open", "hourly", "daily", "weekly"];
pub const STATES: [&str; 4] = ["ok", "stale", "broken", "disabled"];
pub const MAX_DAY: u64 = 1_000_000;

fn stale_after(refresh: &str) -> Option<u64> {
    match refresh {
        "hourly" => Some(1),
        "daily" => Some(2),
        "weekly" => Some(8),
        "on-open" => Some(30),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataConnection {
    pub name: String,
    pub kind: String,
    pub source: String,
    pub refresh: String,
    pub state: String,
    pub last_day: u64,
}
impl DataConnection {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "connection name", 80)?;
        one_of(&self.kind, &KINDS, "connection kind")?;
        valid_text(&self.source, "connection source", 300)?;
        one_of(&self.refresh, &REFRESHES, "connection refresh")?;
        one_of(&self.state, &STATES, "connection state")?;
        bounded(self.last_day, MAX_DAY, "connection last day")?;
        if (self.kind == "web" || self.kind == "api") && !self.source.starts_with("https://") {
            return Err(format!(
                "connection {:?} is {} but its source is not https; refusing",
                self.name, self.kind
            ));
        }
        if self.state == "disabled" && self.refresh != "manual" {
            return Err(format!(
                "connection {:?} is disabled but refreshes {}; refusing",
                self.name, self.refresh
            ));
        }
        Ok(())
    }
    /// Spec: `name|kind|source|refresh|state|last-day`.
    pub fn parse_spec(spec: &str) -> Result<DataConnection, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "connection spec {spec:?} wants name|kind|source|refresh|state|last-day"
            ));
        }
        let entry = DataConnection {
            name: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            source: parts[2].trim().into(),
            refresh: parts[3].trim().into(),
            state: parts[4].trim().into(),
            last_day: num(parts[5], "connection last-day")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.name, self.kind, self.source, self.refresh, self.state, self.last_day
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} {} refresh {} state {} last day {}",
            self.name, self.kind, self.source, self.refresh, self.state, self.last_day
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataConnectionsBook {
    pub sheet: String,
    pub as_of_day: u64,
    pub entries: Vec<DataConnection>,
}
impl Default for DataConnectionsBook {
    fn default() -> Self {
        DataConnectionsBook {
            sheet: "sheet".into(),
            as_of_day: 0,
            entries: Vec::new(),
        }
    }
}
impl DataConnectionsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.sheet, "connections sheet", 120)?;
        bounded(self.as_of_day, MAX_DAY, "connections as-of day")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} connections; refusing"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.name == e.name) {
                return Err(format!(
                    "connection {:?} is recorded twice; refusing duplicate",
                    e.name
                ));
            }
            if e.last_day > self.as_of_day && self.as_of_day != 0 {
                return Err(format!(
                    "connection {:?} last refreshed day {} after as-of {}; refusing",
                    e.name, e.last_day, self.as_of_day
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.sheet.clone(), self.as_of_day.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<DataConnectionsBook, String> {
        if parts.len() != 2 {
            return Err("data connections book record is malformed".into());
        }
        Ok(DataConnectionsBook {
            sheet: parts[0].clone(),
            as_of_day: num(&parts[1], "connections as-of day")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = DataConnection::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} connections; refusing"));
        }
        if self.entries.iter().any(|e| e.name == entry.name) {
            return Err(format!(
                "connection {:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: as-of day number.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<DataConnectionsBook, String> {
        let mut book = DataConnectionsBook {
            sheet: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            book.as_of_day = num(header, "connections as-of day")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one connection, or `refresh:<name>:<day>`
    /// (records a refresh; fetches nothing) or
    /// `state:<name>:<state>` with legal transitions only:
    /// broken must pass through stale before ok.
    ///
    /// Transactional: the record is applied to a candidate
    /// clone and only swapped in on success, so a refused
    /// record (for example a refresh or new entry dated
    /// after the book's as-of day, caught by book-level
    /// validation after the entry itself was mutated or
    /// pushed) leaves the book exactly as it was.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        *self = candidate;
        Ok(lines)
    }
    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("refresh:") {
            let (name, day) = rest
                .rsplit_once(':')
                .ok_or("connection refresh wants refresh:<name>:<day>")?;
            let day = num(day, "connection refresh day")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.name == name)
                .ok_or_else(|| format!("no connection {name:?} recorded; refusing"))?;
            if entry.state == "broken" || entry.state == "disabled" {
                return Err(format!(
                    "connection {name:?} is {} and cannot refresh; refusing",
                    entry.state
                ));
            }
            if day < entry.last_day {
                return Err(format!(
                    "connection {name:?} refresh day {day} is before last day {}; refusing",
                    entry.last_day
                ));
            }
            entry.last_day = day;
            entry.state = "ok".into();
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Refreshed (recorded) {line} on sheet {:?}.", self.sheet),
                "Recorded model only: nothing was fetched or contacted.".into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("state:") {
            let (name, state) = rest
                .rsplit_once(':')
                .ok_or("connection state wants state:<name>:<state>")?;
            one_of(state.trim(), &STATES, "connection state")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.name == name)
                .ok_or_else(|| format!("no connection {name:?} recorded; refusing"))?;
            let legal = matches!(
                (entry.state.as_str(), state.trim()),
                ("ok", "stale" | "broken" | "disabled")
                    | ("stale", "ok" | "broken" | "disabled")
                    | ("broken", "stale" | "disabled")
                    | ("disabled", "stale")
            );
            if !legal {
                return Err(format!(
                    "connection {name:?} cannot go {} to {}; refusing illegal transition",
                    entry.state,
                    state.trim()
                ));
            }
            let mut candidate = entry.clone();
            candidate.state = state.trim().into();
            if candidate.state == "disabled" {
                candidate.refresh = "manual".into();
            }
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("State set: {line} on sheet {:?}.", self.sheet),
                "Recorded model only: nothing was fetched or contacted.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} on sheet {:?}.", self.sheet),
            "Recorded model only: nothing was fetched or contacted.".into(),
        ])
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no external data connections recorded".into());
        }
        for e in &self.entries {
            if e.state == "broken" {
                lines.push(format!(
                    "broken: connection {} ({}) is broken",
                    e.name, e.source
                ));
            }
            if e.state == "stale" {
                lines.push(format!("stale: connection {} is marked stale", e.name));
            }
            if let Some(limit) = stale_after(&e.refresh) {
                let age = self.as_of_day.saturating_sub(e.last_day);
                if age > limit && e.state == "ok" {
                    lines.push(format!(
                        "overdue-refresh: connection {} refreshes {} but last ran {age} day(s) ago",
                        e.name, e.refresh
                    ));
                }
            }
            if self.entries.iter().filter(|x| x.source == e.source).count() > 1
                && self.entries.iter().position(|x| x.source == e.source)
                    == self.entries.iter().position(|x| x.name == e.name)
            {
                lines.push(format!(
                    "duplicate-source: source {} is recorded more than once",
                    e.source
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Connections audit clean: {} connection(s) as of day {}.",
                self.entries.len(),
                self.as_of_day
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut due: Vec<&DataConnection> = self
            .entries
            .iter()
            .filter(|e| e.state != "disabled" && e.state != "broken")
            .collect();
        due.sort_by_key(|e| e.last_day);
        let mut lines = vec![format!(
            "Refresh plan for sheet {:?} as of day {} (oldest first):",
            self.sheet, self.as_of_day
        )];
        for e in due {
            lines.push(format!(
                "  {} ({}, {}, last day {})",
                e.name, e.kind, e.refresh, e.last_day
            ));
        }
        lines.push("Plan only: nothing was fetched or contacted.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "data connections: {:?}, {} connection(s), as of day {}",
            self.sheet,
            self.entries.len(),
            self.as_of_day
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded model only: nothing was fetched or contacted.".into());
        lines
    }
    pub fn demo() -> DataConnectionsBook {
        DataConnectionsBook::parse_spec("Budget", "21010",
            "prices|web|https://example.com/prices.csv|daily|ok|21000;ledger|database|ledger-db|weekly|broken|20990;notes|csv|notes.csv|manual|stale|21009")
            .expect("demo data connections book is valid")
    }
}

impl DataConnectionsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-data-connections v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<DataConnectionsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-data-connections v1") {
            return Err("data_connections file has an unknown header".into());
        }
        let mut book: Option<DataConnectionsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("data_connections file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(DataConnectionsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("data_connections entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "data_connections file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("data_connections file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const DATA_CONNECTIONS_FILE: &str = "data-connections.txt";
pub fn data_connections_path(dir: &Path) -> PathBuf {
    dir.join(DATA_CONNECTIONS_FILE)
}
pub fn load_data_connections(dir: &Path) -> Result<Option<DataConnectionsBook>, String> {
    let path = data_connections_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "data_connections {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "data_connections file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("data_connections file {} is not UTF-8", path.display()))?;
    DataConnectionsBook::decode(&text).map(Some)
}
pub fn save_data_connections(dir: &Path, book: &DataConnectionsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = data_connections_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "data_connections {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".data_connections.tmp-{}-{}",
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
    fn demo_audit_plan_and_steps() {
        let mut book = DataConnectionsBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("broken: connection ledger"), "{f}");
        assert!(f.contains("overdue-refresh: connection prices"), "{f}");
        assert!(f.contains("stale: connection notes"), "{f}");
        assert!(book.plan().join("\n").contains("oldest first"));
        assert!(
            book.apply_record("refresh:ledger:21010").is_err(),
            "broken cannot refresh"
        );
        assert!(
            book.apply_record("state:ledger:ok").is_err(),
            "broken must pass stale"
        );
        book.apply_record("state:ledger:stale").unwrap();
        book.apply_record("refresh:ledger:21010").unwrap();
        assert!(book.apply_record("refresh:prices:21000").is_ok());
        assert!(
            book.apply_record("prices|web|https://example.com/p.csv|daily|ok|21010")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn credential_and_kind_refusals() {
        assert!(DataConnectionsBook::parse_spec(
            "S",
            "1",
            "x|web|https://user:pass@example.com/a|daily|ok|1"
        )
        .is_err());
        assert!(DataConnectionsBook::parse_spec(
            "S",
            "1",
            "x|web|https://example.com/a?token=abc|daily|ok|1"
        )
        .is_err());
        assert!(
            DataConnectionsBook::parse_spec("S", "1", "x|web|http://example.com/a|daily|ok|1")
                .is_err()
        );
        assert!(DataConnectionsBook::parse_spec("S", "1", "x|csv|a.csv|daily|disabled|1").is_err());
        assert!(
            DataConnectionsBook::parse_spec("S", "1", "x|csv|a.csv|daily|ok|2").is_err(),
            "future"
        );
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DataConnectionsBook::demo();
        assert_eq!(DataConnectionsBook::decode(&book.encode()).unwrap(), book);
        assert!(DataConnectionsBook::decode("nope\n").is_err());
        assert!(DataConnectionsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(DataConnectionsBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-data_connections-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_data_connections(&dir).unwrap(), None);
        save_data_connections(&dir, &book).unwrap();
        assert_eq!(load_data_connections(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(data_connections_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(data_connections_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, data_connections_path(&dir)).unwrap();
            assert!(load_data_connections(&dir).is_err());
            assert!(save_data_connections(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refused_future_refresh_leaves_book_unchanged() {
        // Demo book is as of day 21010; notes is stale, last day 21009.
        let mut book = DataConnectionsBook::demo();
        let before = book.clone();
        let err = book.apply_record("refresh:notes:21011").unwrap_err();
        assert!(err.contains("after as-of"), "{err}");
        assert_eq!(book, before, "refused refresh must not mutate the book");
        assert_eq!(book.entries[2].state, "stale");
        assert_eq!(book.entries[2].last_day, 21009);
        book.validate().unwrap();
    }

    #[test]
    fn refused_future_record_leaves_book_unchanged() {
        let mut book = DataConnectionsBook::demo();
        let before = book.clone();
        let err = book
            .apply_record("extra|csv|extra.csv|manual|ok|21011")
            .unwrap_err();
        assert!(err.contains("after as-of"), "{err}");
        assert_eq!(book, before, "refused record must not mutate the book");
        assert!(book.entries.iter().all(|e| e.name != "extra"));
        book.validate().unwrap();
    }

    #[test]
    fn refused_state_change_leaves_book_unchanged() {
        // A book that is already invalid (future-dated entry pushed
        // directly) refuses a state change at book validation; the
        // refusal must still leave every entry as it was.
        let mut book = DataConnectionsBook::demo();
        book.entries.push(DataConnection {
            name: "future".into(),
            kind: "csv".into(),
            source: "future.csv".into(),
            refresh: "manual".into(),
            state: "ok".into(),
            last_day: 21011,
        });
        let before = book.clone();
        assert!(book.apply_record("state:notes:ok").is_err());
        assert_eq!(book, before, "refused state change must not mutate");
    }
}
