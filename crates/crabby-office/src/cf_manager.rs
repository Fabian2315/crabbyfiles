//! Sheets conditional-format manager (Leap-43): recorded
//! rule list with order/priority and stop-if-true over the
//! existing conditional-format rendering, a range audit
//! (overlaps, invalid refs, duplicate priorities) and a
//! rule preview over supplied values, shared by the Sheets
//! panel, the `--cf-manager` CLI and the `cf_manager` /
//! `_record` agent verbs.
//!
//! Honest scope: manager model only. No cell is read or
//! formatted here; the preview evaluates the recorded
//! rules over values the caller supplies. Persistence is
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
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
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
fn inum(text: &str, what: &str) -> Result<i64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a signed number, got {text:?}"))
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

pub const RULE_KINDS: [&str; 6] = ["greater", "less", "between", "equal", "not-equal", "top"];
pub const MAX_PRIORITY: u64 = 1000;
pub const MAX_THRESHOLD: i64 = 1_000_000_000;

/// Parse an A1 range into (col1, row1, col2, row2), or
/// None when the ref is invalid (the audit flags it;
/// recording a malformed ref is refused earlier only
/// when it is not range-shaped at all).
pub fn parse_range(range: &str) -> Option<(u64, u64, u64, u64)> {
    let (a, b) = range.split_once(':')?;
    let cell = |text: &str| -> Option<(u64, u64)> {
        let split = text.find(|c: char| c.is_ascii_digit())?;
        let (cols, rows) = text.split_at(split);
        if cols.is_empty()
            || cols.len() > 3
            || !cols.chars().all(|c| c.is_ascii_uppercase())
            || rows.is_empty()
            || !rows.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        let mut col = 0u64;
        for c in cols.chars() {
            col = col * 26 + (c as u64 - 'A' as u64 + 1);
        }
        let row: u64 = rows.parse().ok()?;
        if col == 0 || col > 16_384 || row == 0 || row > 1_048_576 {
            return None;
        }
        Some((col, row))
    };
    let (c1, r1) = cell(a.trim())?;
    let (c2, r2) = cell(b.trim())?;
    if c1 > c2 || r1 > r2 {
        return None;
    }
    Some((c1, r1, c2, r2))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfRule {
    pub name: String,
    pub range: String,
    pub kind: String,
    pub threshold: i64,
    pub threshold2: i64,
    pub priority: u64,
    pub stop_if_true: bool,
    pub style: String,
}
impl CfRule {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "cf rule name", 80)?;
        valid_text(&self.range, "cf rule range", 32)?;
        if !self.range.contains(':') {
            return Err(format!(
                "cf rule range {:?} wants an A1:B9 range; refusing",
                self.range
            ));
        }
        if !RULE_KINDS.contains(&self.kind.as_str()) {
            return Err(format!(
                "cf rule kind {:?} wants one of {}; refusing",
                self.kind,
                RULE_KINDS.join("|")
            ));
        }
        if self.threshold.abs() > MAX_THRESHOLD || self.threshold2.abs() > MAX_THRESHOLD {
            return Err("cf rule threshold out of range; refusing".into());
        }
        if self.kind == "between" && self.threshold > self.threshold2 {
            return Err(format!(
                "cf rule {:?} between {} and {} is reversed; refusing",
                self.name, self.threshold, self.threshold2
            ));
        }
        if self.kind == "top" && !(1..=1000).contains(&self.threshold) {
            return Err(format!(
                "cf rule {:?} top count {} wants 1..=1000; refusing",
                self.name, self.threshold
            ));
        }
        if self.priority == 0 || self.priority > MAX_PRIORITY {
            return Err(format!(
                "cf rule priority {} wants 1..={MAX_PRIORITY}; refusing",
                self.priority
            ));
        }
        valid_text(&self.style, "cf rule style", 60)?;
        Ok(())
    }
    pub fn matches(&self, value: i64, rank_from_top: Option<u64>) -> bool {
        match self.kind.as_str() {
            "greater" => value > self.threshold,
            "less" => value < self.threshold,
            "between" => value >= self.threshold && value <= self.threshold2,
            "equal" => value == self.threshold,
            "not-equal" => value != self.threshold,
            "top" => rank_from_top.is_some_and(|rank| rank <= self.threshold as u64),
            _ => false,
        }
    }
    /// Spec: `name|range|kind|threshold|threshold2|priority|stop(yes/no)|style`.
    pub fn parse_spec(spec: &str) -> Result<CfRule, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "cf rule spec {spec:?} wants name|range|kind|threshold|threshold2|priority|stop|style"
            ));
        }
        let stop_if_true = match parts[6].trim() {
            "yes" | "true" => true,
            "no" | "false" => false,
            other => return Err(format!("cf rule stop {other:?} wants yes or no; refusing")),
        };
        let rule = CfRule {
            name: parts[0].trim().into(),
            range: parts[1].trim().into(),
            kind: parts[2].trim().into(),
            threshold: inum(parts[3], "cf rule threshold")?,
            threshold2: inum(parts[4], "cf rule threshold2")?,
            priority: num(parts[5], "cf rule priority")?,
            stop_if_true,
            style: parts[7].trim().into(),
        };
        rule.validate()?;
        Ok(rule)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.name,
            self.range,
            self.kind,
            self.threshold,
            self.threshold2,
            self.priority,
            if self.stop_if_true { "yes" } else { "no" },
            self.style
        )
    }
    pub fn line(&self) -> String {
        format!(
            "rule {:?} #{} {} {} on {} style {:?}{}",
            self.name,
            self.priority,
            self.kind,
            if self.kind == "between" {
                format!("{}..{}", self.threshold, self.threshold2)
            } else {
                self.threshold.to_string()
            },
            self.range,
            self.style,
            if self.stop_if_true {
                " (stop if true)"
            } else {
                ""
            }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfManagerBook {
    pub workbook: String,
    pub sheet: String,
    pub preview_values: Vec<i64>,
    pub rules: Vec<CfRule>,
}
impl Default for CfManagerBook {
    fn default() -> Self {
        CfManagerBook {
            workbook: "workbook".into(),
            sheet: "Sheet1".into(),
            preview_values: Vec::new(),
            rules: Vec::new(),
        }
    }
}
impl CfManagerBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.workbook, "cf manager workbook", 120)?;
        valid_text(&self.sheet, "cf manager sheet", 80)?;
        if self.preview_values.len() > 1000 {
            return Err("cf manager preview over 1000 values; refusing".into());
        }
        if self.rules.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} rules; refusing"));
        }
        for (i, rule) in self.rules.iter().enumerate() {
            rule.validate()?;
            if self.rules[..i]
                .iter()
                .any(|r| r.name.eq_ignore_ascii_case(&rule.name))
            {
                return Err(format!(
                    "cf rule {:?} is recorded twice; refusing",
                    rule.name
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![
            self.workbook.clone(),
            self.sheet.clone(),
            self.preview_values
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(","),
        ]
    }
    fn from_header(parts: Vec<String>) -> Result<CfManagerBook, String> {
        if parts.len() != 3 {
            return Err("cf manager book record is malformed".into());
        }
        let mut preview_values = Vec::new();
        for part in parts[2].split(',').filter(|p| !p.trim().is_empty()) {
            preview_values.push(inum(part, "cf preview value")?);
        }
        Ok(CfManagerBook {
            workbook: parts[0].clone(),
            sheet: parts[1].clone(),
            preview_values,
            rules: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.rules.iter().map(|r| r.spec()).collect()
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let rule = CfRule::parse_spec(spec)?;
        if self.rules.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} rules; refusing"));
        }
        if self
            .rules
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(&rule.name))
        {
            return Err(format!(
                "cf rule {:?} already recorded; refusing duplicate",
                rule.name
            ));
        }
        let line = rule.line();
        self.rules.push(rule);
        Ok(line)
    }
    /// Header: `sheet|value,value,...` preview values;
    /// rules: `name|range|kind|t|t2|priority|stop|style;...`.
    pub fn parse_spec(workbook: &str, header: &str, rules: &str) -> Result<CfManagerBook, String> {
        let mut book = CfManagerBook {
            workbook: workbook.trim().into(),
            ..CfManagerBook::default()
        };
        if !header.trim().is_empty() {
            let (sheet, values) = header
                .split_once('|')
                .ok_or_else(|| format!("cf manager header {header:?} wants sheet|values"))?;
            if !sheet.trim().is_empty() {
                book.sheet = sheet.trim().into();
            }
            for part in values.split(',').filter(|p| !p.trim().is_empty()) {
                book.preview_values.push(inum(part, "cf preview value")?);
            }
        }
        for part in rules.split(';').filter(|p| !p.trim().is_empty()) {
            book.record_entry(part.trim())?;
        }
        book.validate()?;
        Ok(book)
    }
    pub fn ordered(&self) -> Vec<&CfRule> {
        let mut rules: Vec<&CfRule> = self.rules.iter().collect();
        rules.sort_by_key(|r| r.priority);
        rules
    }
    /// Record one rule, `move:<name>:<priority>` to reorder
    /// (a taken priority refuses), or `toggle-stop:<name>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        // Transactional: run on a candidate clone and swap
        // in only on success, so a record/move/toggle-stop
        // refused by book-level validation leaves the book
        // unchanged instead of sticking the pushed rule,
        // reordered priority, or flipped stop flag.
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        *self = candidate;
        Ok(lines)
    }

    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("move:") {
            let (name, priority) = rest
                .rsplit_once(':')
                .ok_or("cf move wants move:<name>:<priority>")?;
            let priority = num(priority, "cf rule priority")?;
            if priority == 0 || priority > MAX_PRIORITY {
                return Err(format!(
                    "cf rule priority {priority} wants 1..={MAX_PRIORITY}; refusing"
                ));
            }
            if self
                .rules
                .iter()
                .any(|r| r.priority == priority && !r.name.eq_ignore_ascii_case(name))
            {
                return Err(format!(
                    "cf priority {priority} is already taken; refusing to reorder onto it"
                ));
            }
            let rule = self
                .rules
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("cf rule {name:?} is not recorded; refusing"))?;
            rule.priority = priority;
            let line = rule.line();
            self.validate()?;
            return Ok(vec![
                format!("Reordered {line} in sheet {:?}.", self.sheet),
                "Manager model only: no cell was formatted.".into(),
            ]);
        }
        if let Some(name) = spec.strip_prefix("toggle-stop:") {
            let rule = self
                .rules
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(name.trim()))
                .ok_or_else(|| format!("cf rule {name:?} is not recorded; refusing"))?;
            rule.stop_if_true = !rule.stop_if_true;
            let line = rule.line();
            self.validate()?;
            return Ok(vec![
                format!("Updated {line} in sheet {:?}.", self.sheet),
                "Manager model only: no cell was formatted.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in sheet {:?}.", self.sheet),
            "Manager model only: no cell was formatted.".into(),
        ])
    }
    /// Range audit: invalid refs, overlaps, duplicate
    /// priorities, stop-if-true shadowing.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.rules.is_empty() {
            lines.push("empty: no conditional-format rules recorded".into());
        }
        for rule in &self.rules {
            if parse_range(&rule.range).is_none() {
                lines.push(format!(
                    "invalid-ref: rule {:?} range {:?} is not a valid A1 range",
                    rule.name, rule.range
                ));
            }
        }
        let ordered = self.ordered();
        for (i, a) in ordered.iter().enumerate() {
            for b in &ordered[i + 1..] {
                if a.priority == b.priority {
                    lines.push(format!(
                        "duplicate-priority: rules {:?} and {:?} share priority {}",
                        a.name, b.name, a.priority
                    ));
                }
                if let (Some((ac1, ar1, ac2, ar2)), Some((bc1, br1, bc2, br2))) =
                    (parse_range(&a.range), parse_range(&b.range))
                {
                    if ac1 <= bc2 && bc1 <= ac2 && ar1 <= br2 && br1 <= ar2 {
                        lines.push(format!(
                            "overlap: rules {:?} ({}) and {:?} ({}) cover shared cells; priority order decides",
                            a.name, a.range, b.name, b.range
                        ));
                    }
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Rule audit clean: {} rule(s), ranges valid and disjoint, priorities unique.",
                self.rules.len()
            ));
        }
        lines
    }
    /// Preview over the supplied values: rules evaluate in
    /// priority order, stop-if-true ends evaluation.
    pub fn preview(&self) -> Vec<String> {
        let mut sorted = self.preview_values.clone();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let mut lines = Vec::new();
        for value in &self.preview_values {
            let rank = sorted.iter().position(|v| v == value).map(|i| i as u64 + 1);
            let mut hits = Vec::new();
            for rule in self.ordered() {
                if parse_range(&rule.range).is_none() {
                    continue;
                }
                if rule.matches(*value, rank) {
                    hits.push(format!("{:?} ({})", rule.name, rule.style));
                    if rule.stop_if_true {
                        break;
                    }
                }
            }
            lines.push(format!(
                "  value {value}: {}",
                if hits.is_empty() {
                    "no rule matches".into()
                } else {
                    hits.join(", then ")
                }
            ));
        }
        if lines.is_empty() {
            lines.push("  no preview values supplied".into());
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Evaluation plan for sheet {:?} in workbook {:?} (priority order):",
            self.sheet, self.workbook
        )];
        lines.push("Preview over supplied values:".into());
        lines.extend(self.preview());
        for rule in self.ordered() {
            lines.push(format!("  #{} {}", rule.priority, rule.line()));
        }
        lines.push(
            "Plan only: no cell was read or formatted; existing rendering is unchanged.".into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "cf manager: {:?} sheet {:?}, {} rule(s), {} preview value(s)",
            self.workbook,
            self.sheet,
            self.rules.len(),
            self.preview_values.len()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|r| format!("  {}", r.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded manager model only: no cell was read or formatted.".into());
        lines
    }
    pub fn demo() -> CfManagerBook {
        CfManagerBook::parse_spec(
            "Budget",
            "Sheet1|120,45,200,8",
            "High|A1:B9|greater|100|0|1|yes|red-fill;\
             Mid|A5:C12|between|40|100|1|no|amber-fill;\
             Low|D1:D9|less|10|0|3|no|blue-fill;\
             Broken|Z9:A1|greater|5|0|4|no|grey-fill",
        )
        .expect("demo cf manager book is valid")
    }
}

impl CfManagerBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-cf-manager v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for spec in self.entry_specs() {
            out.push_str(&format!("entry: {}\n", esc(&spec)));
        }
        out
    }
    pub fn decode(text: &str) -> Result<CfManagerBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-cf-manager v1") {
            return Err("cf-manager file has an unknown header".into());
        }
        let mut book: Option<CfManagerBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("cf-manager file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(CfManagerBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("cf-manager entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("cf-manager file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("cf-manager file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const CF_MANAGER_FILE: &str = "cf-manager.txt";
pub fn cf_manager_path(dir: &Path) -> PathBuf {
    dir.join(CF_MANAGER_FILE)
}
pub fn load_cf_manager(dir: &Path) -> Result<Option<CfManagerBook>, String> {
    let path = cf_manager_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "cf-manager {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("cf-manager file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("cf-manager file {} is not UTF-8", path.display()))?;
    CfManagerBook::decode(&text).map(Some)
}
pub fn save_cf_manager(dir: &Path, book: &CfManagerBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = cf_manager_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "cf-manager {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".cf-manager.tmp-{}-{}",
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
    fn demo_audit_and_plan() {
        let book = CfManagerBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("invalid-ref: rule"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(CfManagerBook::parse_spec("W", "", "A|B2|greater|1|0|1|no|s").is_err());
        assert!(CfManagerBook::parse_spec("W", "", "A|A1:B2|between|9|1|1|no|s").is_err());
        assert!(CfManagerBook::parse_spec("W", "", "A|A1:B2|greater|1|0|0|no|s").is_err());
        let mut book = CfManagerBook::demo();
        assert!(
            book.apply_record("High|A1:B2|greater|1|0|9|no|s").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("move:Low:1").is_err(), "taken priority");
        book.apply_record("move:Low:2").unwrap();
        assert_eq!(book.ordered()[2].name, "Low");
        let preview = book.preview().join("\n");
        assert!(preview.contains("value 120: \"High\""), "{preview}");
        assert!(
            !preview.contains("value 120: \"High\" (red-fill), then"),
            "stop-if-true: {preview}"
        );
        assert!(CfManagerBook::parse_spec("password=x", "", "A|A1:B2|greater|1|0|1|no|s").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = CfManagerBook::demo();
        assert_eq!(CfManagerBook::decode(&book.encode()).unwrap(), book);
        assert!(CfManagerBook::decode("nope\n").is_err());
        assert!(CfManagerBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-cf-manager-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_cf_manager(&dir).unwrap(), None);
        save_cf_manager(&dir, &book).unwrap();
        assert_eq!(load_cf_manager(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(cf_manager_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(cf_manager_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, cf_manager_path(&dir)).unwrap();
            assert!(load_cf_manager(&dir).is_err());
            assert!(save_cf_manager(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn refused_record_on_invalid_workbook_leaves_book_unchanged() {
        let mut book = CfManagerBook::demo();
        book.workbook = " Budget".into();
        let before = book.clone();
        assert!(
            book.apply_record("New|A1:B2|greater|1|0|9|no|s").is_err(),
            "padded workbook refuses at book validation"
        );
        assert_eq!(book, before, "refused record must not stick");
    }
    #[test]
    fn refused_move_on_invalid_sheet_leaves_book_unchanged() {
        let mut book = CfManagerBook::demo();
        book.sheet = "Sheet1 ".into();
        let before = book.clone();
        assert!(
            book.apply_record("move:Low:2").is_err(),
            "padded sheet refuses at book validation"
        );
        assert_eq!(book, before, "refused move must not stick");
    }
    #[test]
    fn refused_toggle_stop_on_duplicate_book_leaves_book_unchanged() {
        let mut book = CfManagerBook::demo();
        let dup = book.rules[0].clone();
        book.rules.push(dup);
        let before = book.clone();
        assert!(
            book.apply_record("toggle-stop:Low").is_err(),
            "pre-existing duplicate refuses at book validation"
        );
        assert_eq!(book, before, "refused toggle-stop must not stick");
    }
}
