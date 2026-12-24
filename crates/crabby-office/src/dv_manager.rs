//! Sheets data-validation manager depth (Leap-45): rule
//! list/order, input-message and error-alert audit, and
//! invalid-cell findings over supplied values, over the
//! existing Leap-22 DV rules in `sheet`. Shared by the
//! Sheets panel, the `--dv-manager` CLI and the
//! `sheets.dv_manager` / `_record` agent verbs.
//!
//! Honest scope: recorded manager model only. Supplied
//! values are evaluated against the recorded operands;
//! no workbook cell is read or changed. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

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
#[allow(dead_code)]
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}

pub const KINDS: [&str; 7] = [
    "whole", "decimal", "date", "time", "textlen", "list", "custom",
];
pub const ALERTS: [&str; 4] = ["stop", "warning", "information", "none"];
pub const MAX_PRIORITY: u64 = 500;

fn parse_addr(text: &str) -> Result<(u64, u64), String> {
    let text = text.trim().trim_start_matches('$');
    let split = text
        .find(|c: char| c.is_ascii_digit())
        .ok_or_else(|| format!("cell {text:?} wants A1 form; refusing"))?;
    let (col, row) = text.split_at(split);
    let row = row.trim_start_matches('$');
    if col.is_empty() || col.len() > 3 || !col.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("cell {text:?} wants A1 form; refusing"));
    }
    let mut c = 0u64;
    for ch in col.chars() {
        c = c * 26 + (ch.to_ascii_uppercase() as u64 - 'A' as u64 + 1);
    }
    let r: u64 = row
        .parse()
        .map_err(|_| format!("cell {text:?} wants A1 form; refusing"))?;
    if r == 0 || r > 1_048_576 || c > 16_384 {
        return Err(format!("cell {text:?} is out of sheet bounds; refusing"));
    }
    Ok((c, r))
}
fn parse_range(text: &str) -> Result<((u64, u64), (u64, u64)), String> {
    let mut parts = text.split(':');
    let lo = parse_addr(parts.next().unwrap_or(""))?;
    let hi = match parts.next() {
        Some(p) => parse_addr(p)?,
        None => lo,
    };
    if parts.next().is_some() || lo.0 > hi.0 || lo.1 > hi.1 {
        return Err(format!("range {text:?} is reversed or malformed; refusing"));
    }
    Ok((lo, hi))
}
fn operand_ok(kind: &str, operand: &str) -> Result<(), String> {
    valid_text(operand, "dv operand", 200)?;
    match kind {
        "list" => {
            let items: Vec<&str> = operand.split(',').collect();
            if items.iter().any(|i| i.trim().is_empty()) || items.len() > 100 {
                return Err("dv list operand wants 1..=100 non-empty choices; refusing".into());
            }
        }
        "whole" | "decimal" | "textlen" => {
            let body = operand
                .strip_prefix(">=")
                .or_else(|| operand.strip_prefix("<="))
                .or_else(|| operand.strip_prefix('>'))
                .or_else(|| operand.strip_prefix('<'))
                .or_else(|| operand.strip_prefix('='))
                .unwrap_or(operand);
            for part in body.split("..") {
                part.trim().parse::<f64>().map_err(|_| {
                    format!("dv operand {operand:?} wants a number, comparison or a..b; refusing")
                })?;
            }
            if body.contains("..") {
                let mut it = body.split("..");
                let a: f64 = it.next().unwrap().trim().parse().unwrap();
                let b: f64 = it.next().unwrap().trim().parse().unwrap();
                if a > b {
                    return Err(format!("dv operand {operand:?} is reversed; refusing"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn value_passes(kind: &str, operand: &str, value: &str) -> Option<bool> {
    match kind {
        "list" => Some(operand.split(',').any(|i| i.trim() == value)),
        "whole" | "decimal" | "textlen" => {
            let v = if kind == "textlen" {
                value.chars().count() as f64
            } else {
                value.parse::<f64>().ok()?
            };
            if kind == "whole" && v.fract() != 0.0 {
                return Some(false);
            }
            if let Some(rest) = operand.strip_prefix(">=") {
                rest.trim().parse::<f64>().ok().map(|n| v >= n)
            } else if let Some(rest) = operand.strip_prefix("<=") {
                rest.trim().parse::<f64>().ok().map(|n| v <= n)
            } else if let Some(rest) = operand.strip_prefix('>') {
                rest.trim().parse::<f64>().ok().map(|n| v > n)
            } else if let Some(rest) = operand.strip_prefix('<') {
                rest.trim().parse::<f64>().ok().map(|n| v < n)
            } else if let Some(rest) = operand.strip_prefix('=') {
                rest.trim().parse::<f64>().ok().map(|n| v == n)
            } else if operand.contains("..") {
                let mut it = operand.split("..");
                let a: f64 = it.next()?.trim().parse().ok()?;
                let b: f64 = it.next()?.trim().parse().ok()?;
                Some(v >= a && v <= b)
            } else {
                operand.trim().parse::<f64>().ok().map(|n| v == n)
            }
        }
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DvManagerRule {
    pub id: String,
    pub range: String,
    pub kind: String,
    pub operand: String,
    pub priority: u64,
    pub prompt: String,
    pub alert: String,
    pub blank: String,
}
impl DvManagerRule {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.id, "dv rule id", 80)?;
        parse_range(&self.range)?;
        one_of(&self.kind, &KINDS, "dv kind")?;
        operand_ok(&self.kind, &self.operand)?;
        if self.priority == 0 || self.priority > MAX_PRIORITY {
            return Err(format!(
                "dv priority {} wants 1..={MAX_PRIORITY}; refusing",
                self.priority
            ));
        }
        one_of(&self.prompt, &["yes", "no"], "dv input message")?;
        one_of(&self.alert, &ALERTS, "dv error alert")?;
        one_of(&self.blank, &["yes", "no"], "dv allow blank")?;
        Ok(())
    }
    /// Spec: `id|range|kind|operand|priority|prompt|alert|blank`.
    pub fn parse_spec(spec: &str) -> Result<DvManagerRule, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "dv rule spec {spec:?} wants id|range|kind|operand|priority|prompt|alert|blank"
            ));
        }
        let entry = DvManagerRule {
            id: parts[0].trim().into(),
            range: parts[1].trim().into(),
            kind: parts[2].trim().into(),
            operand: parts[3].trim().into(),
            priority: num(parts[4], "dv priority")?,
            prompt: parts[5].trim().into(),
            alert: parts[6].trim().into(),
            blank: parts[7].trim().into(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.id,
            self.range,
            self.kind,
            self.operand,
            self.priority,
            self.prompt,
            self.alert,
            self.blank
        )
    }
    pub fn line(&self) -> String {
        format!(
            "#{} {} {} {} {} (input message {}, error alert {}, blank {})",
            self.priority,
            self.id,
            self.range,
            self.kind,
            self.operand,
            self.prompt,
            self.alert,
            self.blank
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DvManagerBook {
    pub sheet: String,
    /// Supplied values `A1=5,B2=Red` evaluated for findings.
    pub values: String,
    pub entries: Vec<DvManagerRule>,
}
impl Default for DvManagerBook {
    fn default() -> Self {
        DvManagerBook {
            sheet: "sheet".into(),
            values: String::new(),
            entries: Vec::new(),
        }
    }
}
impl DvManagerBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.sheet, "dv sheet", 120)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} dv rules; refusing"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.id == e.id) {
                return Err(format!(
                    "dv rule {:?} is recorded twice; refusing duplicate",
                    e.id
                ));
            }
        }
        self.supplied()?;
        Ok(())
    }
    fn supplied(&self) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        if self.values.trim().is_empty() {
            return Ok(out);
        }
        if self.values.chars().count() > 4000 {
            return Err("dv supplied values over 4000 chars; refusing".into());
        }
        for part in self.values.split(',') {
            let (addr, value) = part
                .split_once('=')
                .ok_or_else(|| format!("dv supplied value {part:?} wants CELL=value; refusing"))?;
            parse_addr(addr)?;
            valid_text(value, "dv supplied value", 200)?;
            if out
                .iter()
                .any(|(a, _): &(String, String)| a.eq_ignore_ascii_case(addr.trim()))
            {
                return Err(format!(
                    "dv supplied cell {addr:?} repeats; refusing duplicate"
                ));
            }
            out.push((addr.trim().to_string(), value.trim().to_string()));
        }
        if out.len() > 200 {
            return Err("dv supplied values over 200 cells; refusing".into());
        }
        Ok(out)
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.sheet.clone(), self.values.clone()]
    }
    fn from_header(parts: Vec<String>) -> Result<DvManagerBook, String> {
        if parts.len() != 2 {
            return Err("dv manager book record is malformed".into());
        }
        Ok(DvManagerBook {
            sheet: parts[0].clone(),
            values: parts[1].clone(),
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = DvManagerRule::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} dv rules; refusing"));
        }
        if self.entries.iter().any(|e| e.id == entry.id) {
            return Err(format!(
                "dv rule {:?} already recorded; refusing duplicate",
                entry.id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: supplied values `A1=5,B2=Red` (may be empty).
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<DvManagerBook, String> {
        let mut book = DvManagerBook {
            sheet: owner.trim().into(),
            values: header.trim().into(),
            entries: Vec::new(),
        };
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one rule, or `reorder:<id>:<priority>`,
    /// `prompt:<id>:<yes|no>`, `alert:<id>:<style>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        for (prefix, what) in [
            ("reorder:", "priority"),
            ("prompt:", "prompt"),
            ("alert:", "alert"),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (id, value) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| format!("dv {what} step wants {prefix}<id>:<value>"))?;
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.id == id)
                    .ok_or_else(|| format!("no dv rule {id:?} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "priority" => candidate.priority = num(value, "dv priority")?,
                    "prompt" => candidate.prompt = value.trim().into(),
                    _ => candidate.alert = value.trim().into(),
                }
                candidate.validate()?;
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} on sheet {:?}.", self.sheet),
                    "Recorded manager model only: no workbook cell was read or changed.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} on sheet {:?}.", self.sheet),
            "Recorded manager model only: no workbook cell was read or changed.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&DvManagerRule> {
        let mut v: Vec<&DvManagerRule> = self.entries.iter().collect();
        v.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no data-validation rules recorded".into());
        }
        for (i, e) in self.ordered().iter().enumerate() {
            if self
                .entries
                .iter()
                .filter(|x| x.priority == e.priority)
                .count()
                > 1
                && i == self
                    .ordered()
                    .iter()
                    .position(|x| x.priority == e.priority)
                    .unwrap()
            {
                lines.push(format!(
                    "duplicate-priority: priority {} is shared, manager order is ambiguous",
                    e.priority
                ));
            }
            if e.prompt == "no" {
                lines.push(format!(
                    "no-input-message: rule {} ({}) shows no prompt",
                    e.id, e.range
                ));
            }
            if e.alert == "none" {
                lines.push(format!(
                    "no-error-alert: rule {} ({}) accepts invalid entries silently",
                    e.id, e.range
                ));
            }
            if e.alert == "warning" || e.alert == "information" {
                lines.push(format!(
                    "soft-alert: rule {} uses {} alert, invalid entries are accepted",
                    e.id, e.alert
                ));
            }
            for other in self.ordered().iter().skip(i + 1) {
                let (alo, ahi) = parse_range(&e.range).unwrap();
                let (blo, bhi) = parse_range(&other.range).unwrap();
                if alo.0 <= bhi.0 && blo.0 <= ahi.0 && alo.1 <= bhi.1 && blo.1 <= ahi.1 {
                    lines.push(format!(
                        "overlapping-ranges: rules {} ({}) and {} ({}) overlap",
                        e.id, e.range, other.id, other.range
                    ));
                }
            }
        }
        if let Ok(values) = self.supplied() {
            for (addr, value) in &values {
                let cell = parse_addr(addr).unwrap();
                let mut covered = false;
                for e in self.ordered() {
                    let (lo, hi) = parse_range(&e.range).unwrap();
                    if cell.0 >= lo.0 && cell.0 <= hi.0 && cell.1 >= lo.1 && cell.1 <= hi.1 {
                        covered = true;
                        match value_passes(&e.kind, &e.operand, value) {
                            Some(false) => lines.push(format!("invalid-cell: {addr}={value} breaks rule {} ({} {} {})", e.id, e.kind, e.operand, e.alert)),
                            Some(true) => {}
                            None => lines.push(format!("unevaluated-cell: {addr} is under {} rule {}, supplied values are not evaluated for that kind", e.kind, e.id)),
                        }
                    }
                }
                if !covered {
                    lines.push(format!(
                        "uncovered-cell: {addr}={value} is outside every recorded rule"
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "DV manager audit clean: {} rule(s), supplied values pass.",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "DV manager plan for sheet {:?} (priority order):",
            self.sheet
        )];
        for e in self.ordered() {
            lines.push(format!("  {}", e.line()));
        }
        lines.push(
            "Plan only: reorder/prompt/alert steps record manager state; no cell was changed."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "dv manager: {:?}, {} rule(s), {} supplied value(s)",
            self.sheet,
            self.entries.len(),
            self.supplied().map(|v| v.len()).unwrap_or(0)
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
        lines.push("Recorded manager model only: no workbook cell was read or changed.".into());
        lines
    }
    pub fn demo() -> DvManagerBook {
        DvManagerBook::parse_spec("Budget", "B2=-3,C2=Blue,D2=ok",
            "qty|B2:B9|whole|>=1|1|yes|stop|no;colour|C2:C9|list|Red,Green|1|no|none|yes;note|D2:D9|textlen|<=3|2|yes|warning|yes")
            .expect("demo dv manager book is valid")
    }
}

impl DvManagerBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-dv-manager v1\n");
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
    pub fn decode(text: &str) -> Result<DvManagerBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-dv-manager v1") {
            return Err("dv_manager file has an unknown header".into());
        }
        let mut book: Option<DvManagerBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("dv_manager file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(DvManagerBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("dv_manager entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("dv_manager file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("dv_manager file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const DV_MANAGER_FILE: &str = "dv-manager.txt";
pub fn dv_manager_path(dir: &Path) -> PathBuf {
    dir.join(DV_MANAGER_FILE)
}
pub fn load_dv_manager(dir: &Path) -> Result<Option<DvManagerBook>, String> {
    let path = dv_manager_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "dv_manager {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("dv_manager file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("dv_manager file {} is not UTF-8", path.display()))?;
    DvManagerBook::decode(&text).map(Some)
}
pub fn save_dv_manager(dir: &Path, book: &DvManagerBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dv_manager_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "dv_manager {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".dv_manager.tmp-{}-{}",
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
        let mut book = DvManagerBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("invalid-cell: B2=-3"), "{f}");
        assert!(f.contains("invalid-cell: C2=Blue"), "{f}");
        assert!(f.contains("duplicate-priority"), "{f}");
        assert!(f.contains("no-input-message: rule colour"), "{f}");
        assert!(f.contains("no-error-alert: rule colour"), "{f}");
        assert!(book.plan().join("\n").contains("priority order"));
        book.apply_record("reorder:colour:3").unwrap();
        book.apply_record("prompt:colour:yes").unwrap();
        book.apply_record("alert:colour:stop").unwrap();
        assert!(!book.findings().join("\n").contains("duplicate-priority"));
        assert!(book.apply_record("alert:nope:stop").is_err());
        assert!(
            book.apply_record("qty|B2:B9|whole|>=1|9|yes|stop|no")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn bounds_and_bad_specs_refuse() {
        assert!(DvManagerBook::parse_spec("S", "", "r|B9:B2|whole|>=1|1|yes|stop|no").is_err());
        assert!(DvManagerBook::parse_spec("S", "", "r|B2|wild|>=1|1|yes|stop|no").is_err());
        assert!(DvManagerBook::parse_spec("S", "", "r|B2|whole|>=x|1|yes|stop|no").is_err());
        assert!(DvManagerBook::parse_spec("S", "", "r|B2|whole|5..1|1|yes|stop|no").is_err());
        assert!(DvManagerBook::parse_spec("S", "B2=1,B2=2", "").is_err());
        assert!(DvManagerBook::parse_spec("S", "ZZZ9=1", "").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DvManagerBook::demo();
        assert_eq!(DvManagerBook::decode(&book.encode()).unwrap(), book);
        assert!(DvManagerBook::decode("nope\n").is_err());
        assert!(DvManagerBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(DvManagerBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir = std::env::temp_dir().join(format!("crabby-dv_manager-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_dv_manager(&dir).unwrap(), None);
        save_dv_manager(&dir, &book).unwrap();
        assert_eq!(load_dv_manager(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dv_manager_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(dv_manager_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, dv_manager_path(&dir)).unwrap();
            assert!(load_dv_manager(&dir).is_err());
            assert!(save_dv_manager(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
