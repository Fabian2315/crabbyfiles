//! Sheets sparklines manager (Leap-46): recorded
//! in-cell sparkline definitions (cell, kind, source
//! range label, supplied values, markers, state) with
//! computed min/max/trend audit and render plan, shared
//! by the Sheets panel, the `--sparklines` CLI and the
//! `sheets.sparklines` / `_record` agent verbs.
//! Fresh-audit surface: no sparkline model existed over
//! the sheet/chart bases.
//!
//! Honest scope: recorded model over supplied values
//! only. No cell is read and no sparkline is drawn; the
//! render plan names the points a renderer would plot.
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
fn yes_no(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

pub const KINDS: [&str; 3] = ["line", "column", "winloss"];
pub const STATES: [&str; 2] = ["active", "stale"];
pub const MAX_POINTS: usize = 365;
pub const MAX_VALUE: i64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sparkline {
    pub cell: String,
    pub kind: String,
    pub range: String,
    pub values: String,
    pub markers: bool,
    pub state: String,
}
impl Sparkline {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.cell, "sparkline cell", 16)?;
        valid_text(&self.range, "sparkline range", 64)?;
        if self.cell.contains(':') {
            return Err("sparkline cell holds ':'; refusing".into());
        }
        if !self
            .cell
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic())
            .unwrap_or(false)
            || !self
                .cell
                .chars()
                .last()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            return Err(format!(
                "sparkline cell {:?} wants a cell reference like B2; refusing",
                self.cell
            ));
        }
        one_of(&self.kind, &KINDS, "sparkline kind")?;
        one_of(&self.state, &STATES, "sparkline state")?;
        let values = self.value_list()?;
        if values.is_empty() {
            return Err(format!("sparkline {} has no values; refusing", self.cell));
        }
        if values.len() > MAX_POINTS {
            return Err(format!(
                "sparkline {} has {} points over {MAX_POINTS}; refusing",
                self.cell,
                values.len()
            ));
        }
        if self.kind == "winloss" && values.iter().any(|v| ![-1, 0, 1].contains(v)) {
            return Err(format!(
                "winloss sparkline {} values must be -1, 0 or 1; refusing",
                self.cell
            ));
        }
        Ok(())
    }
    /// Spec: `cell|kind|range|values(dot-separated)|markers yes/no|state`.
    pub fn parse_spec(spec: &str) -> Result<Sparkline, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!("sparklines spec {spec:?} wants cell|kind|range|values(dot-separated)|markers yes/no|state"));
        }
        let entry = Sparkline {
            cell: parts[0].trim().into(),
            kind: parts[1].trim().into(),
            range: parts[2].trim().into(),
            values: parts[3].trim().into(),
            markers: yes_no(parts[4].trim(), "sparklines markers")?,
            state: parts[5].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.cell,
            self.kind,
            self.range,
            self.values,
            if self.markers { "yes" } else { "no" },
            self.state
        )
    }
    pub fn line(&self) -> String {
        let v = self.value_list().unwrap_or_default();
        let (min, max) = (
            v.iter().min().copied().unwrap_or(0),
            v.iter().max().copied().unwrap_or(0),
        );
        format!(
            "{} {} over {}: {} point(s), min {min}, max {max}, first {}, last {}, markers {}, {}",
            self.cell,
            self.kind,
            self.range,
            v.len(),
            v.first().copied().unwrap_or(0),
            v.last().copied().unwrap_or(0),
            if self.markers { "yes" } else { "no" },
            self.state
        )
    }
    pub fn value_list(&self) -> Result<Vec<i64>, String> {
        if self.values.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for part in self.values.split('.') {
            let n: i64 = part
                .trim()
                .parse()
                .map_err(|_| format!("sparkline value {part:?} wants a whole number; refusing"))?;
            if n.abs() > MAX_VALUE {
                return Err(format!("sparkline value {n} over {MAX_VALUE}; refusing"));
            }
            out.push(n);
        }
        Ok(out)
    }
    pub fn trend(&self) -> &'static str {
        let v = self.value_list().unwrap_or_default();
        match (v.first(), v.last()) {
            (Some(a), Some(b)) if b > a => "rising",
            (Some(a), Some(b)) if b < a => "falling",
            _ => "flat",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparklinesBook {
    pub sheet: String,
    pub expected_points: u64,
    pub entries: Vec<Sparkline>,
}
impl Default for SparklinesBook {
    fn default() -> Self {
        SparklinesBook {
            sheet: "sheet".into(),
            expected_points: 0,
            entries: Vec::new(),
        }
    }
}
impl SparklinesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.sheet, "sparkline sheet", 120)?;
        bounded(
            self.expected_points,
            MAX_POINTS as u64,
            "sparkline expected points",
        )?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} sparklines entries; refusing"
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.cell == e.cell) {
                return Err(format!(
                    "sparkline cell {0} is recorded twice; refusing duplicate",
                    e.cell
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.sheet.clone(), self.expected_points.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<SparklinesBook, String> {
        if parts.len() != 2 {
            return Err("sparklines book record is malformed".into());
        }
        Ok(SparklinesBook {
            sheet: parts[0].clone(),
            expected_points: num(&parts[1], "sparkline expected points")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = Sparkline::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} sparklines entries; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.cell == entry.cell) {
            return Err(format!(
                "sparkline cell {0} already recorded; refusing duplicate",
                entry.cell
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.validate()?;
        Ok(line)
    }
    /// Header: sparkline expected points.
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<SparklinesBook, String> {
        let mut book = SparklinesBook {
            sheet: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            book.expected_points = num(header, "sparkline expected points")?;
        }
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `state:<cell>:<state>` or `values:<cell>:<dot-values>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        for (prefix, what) in [("state:", "state"), ("values:", "values")] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (cell, value) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| format!("sparkline {what} step wants {prefix}<cell>:<value>"))?;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.cell == cell)
                    .ok_or_else(|| format!("no sparkline at {cell} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "state" => candidate.state = value.trim().into(),
                    _ => candidate.values = value.trim().into(),
                }
                candidate.validate()?;
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} in sheet {:?}.", self.sheet),
                    "Recorded sparkline model only: no cell was read and nothing was drawn.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in {:?}.", self.sheet),
            "Recorded sparkline model only: no cell was read and nothing was drawn.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&Sparkline> {
        let mut v: Vec<&Sparkline> = self.entries.iter().collect();
        v.sort_by(|a, b| a.cell.cmp(&b.cell));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no sparklines recorded".into());
        }
        for e in self.ordered() {
            let v = e.value_list().unwrap_or_default();
            if e.state == "stale" {
                lines.push(format!(
                    "stale: sparkline {} needs refreshed values",
                    e.cell
                ));
            }
            if v.len() == 1 {
                lines.push(format!(
                    "single-point: sparkline {} plots one value",
                    e.cell
                ));
            }
            if v.len() > 1 && v.iter().all(|x| *x == v[0]) {
                lines.push(format!("flat: sparkline {} never changes", e.cell));
            }
            if self.expected_points > 0 && v.len() as u64 != self.expected_points {
                lines.push(format!(
                    "point-count: sparkline {} has {} point(s), expected {}",
                    e.cell,
                    v.len(),
                    self.expected_points
                ));
            }
            if e.kind == "winloss" && v.iter().any(|x| *x == 0) {
                lines.push(format!("winloss-zero: sparkline {} records a draw", e.cell));
            }
            if !e.markers && e.trend() != "flat" {
                lines.push(format!(
                    "no-markers: {} sparkline {} hides its extremes",
                    e.trend(),
                    e.cell
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Sparkline audit clean: {} sparkline(s).",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!("Sparkline render plan for sheet {:?}:", self.sheet)];
        for e in self.ordered() {
            let v = e.value_list().unwrap_or_default();
            lines.push(format!(
                "  draw {} {} in {} from {} point(s), trend {}",
                e.kind,
                e.cell,
                e.range,
                v.len(),
                e.trend()
            ));
        }
        lines.push("Plan only: no cell was read and nothing was drawn.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "sparklines: sheet {:?}, {} sparkline(s)",
            self.sheet,
            self.entries.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded sparkline model only: no cell was read and nothing was drawn.".into());
        lines
    }
    pub fn demo() -> SparklinesBook {
        SparklinesBook::parse_spec("Budget", "6", "B2|line|B3:G3|3.5.4.8.7.9|yes|active;B4|column|B5:G5|2.2.2.2.2|no|active;B6|winloss|B7:G7|1.-1.0.1|no|stale").expect("demo sparklines book is valid")
    }
}

impl SparklinesBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-sparklines v1\n");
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
    pub fn decode(text: &str) -> Result<SparklinesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-sparklines v1") {
            return Err("sparklines file has an unknown header".into());
        }
        let mut book: Option<SparklinesBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("sparklines file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(SparklinesBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("sparklines entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("sparklines file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("sparklines file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const SPARKLINES_FILE: &str = "sparklines.txt";
pub fn sparklines_path(dir: &Path) -> PathBuf {
    dir.join(SPARKLINES_FILE)
}
pub fn load_sparklines(dir: &Path) -> Result<Option<SparklinesBook>, String> {
    let path = sparklines_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "sparklines {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("sparklines file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("sparklines file {} is not UTF-8", path.display()))?;
    SparklinesBook::decode(&text).map(Some)
}
pub fn save_sparklines(dir: &Path, book: &SparklinesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = sparklines_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "sparklines {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".sparklines.tmp-{}-{}",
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
        let mut book = SparklinesBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("flat: sparkline B4"), "{f}");
        assert!(f.contains("stale: sparkline B6"), "{f}");
        assert!(f.contains("point-count: sparkline B6 has 4"), "{f}");
        assert!(book.plan().join("\n").contains("trend rising"));
        book.apply_record("values:B4:1.3.2.6.5.8").unwrap();
        book.apply_record("state:B6:active").unwrap();
        assert!(
            book.apply_record("B2|line|B3:G3|1.2|yes|active").is_err(),
            "duplicate cell"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(SparklinesBook::parse_spec("S", "0", "2B|line|A1:B1|1.2|yes|active").is_err());
        assert!(SparklinesBook::parse_spec("S", "0", "B2|winloss|A1:B1|1.2|yes|active").is_err());
        assert!(SparklinesBook::parse_spec("S", "0", "B2|area|A1:B1|1.2|yes|active").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SparklinesBook::demo();
        assert_eq!(SparklinesBook::decode(&book.encode()).unwrap(), book);
        assert!(SparklinesBook::decode("nope\n").is_err());
        assert!(SparklinesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(SparklinesBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-sparklines-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_sparklines(&dir).unwrap(), None);
        save_sparklines(&dir, &book).unwrap();
        assert_eq!(load_sparklines(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(sparklines_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(sparklines_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, sparklines_path(&dir)).unwrap();
            assert!(load_sparklines(&dir).is_err());
            assert!(save_sparklines(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
