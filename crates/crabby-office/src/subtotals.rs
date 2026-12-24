//! Sheets subtotals + outline groups (Leap-40): recorded
//! data rows (label, group key, value) with subtotal
//! groups by key (sum / count / average / min / max),
//! nested outline levels with collapse state, a grand
//! total and an insert-subtotal-rows plan, shared by the
//! Sheets panel, the `--subtotals` CLI and the
//! `sheets_subtotals` / `sheets_subtotals_record` agent
//! verbs.
//!
//! Honest scope: this is a recorded model over supplied
//! rows. No sheet cells are read, inserted, hidden or
//! rewritten, and collapsing here changes only the model's
//! visible-row plan. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const SUBTOTALS_FILE: &str = "subtotals.txt";
pub const MAX_SUBTOTALS_BYTES: usize = 256 * 1024;
pub const MAX_ROWS: usize = 500;
pub const MAX_GROUPS: usize = 100;
pub const MAX_LEVEL: u64 = 8;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("subtotals {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("subtotals {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("subtotals {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "subtotals {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubtotalFn {
    Sum,
    Count,
    Average,
    Min,
    Max,
}

impl SubtotalFn {
    pub fn parse(text: &str) -> Result<SubtotalFn, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "sum" => Ok(SubtotalFn::Sum),
            "count" => Ok(SubtotalFn::Count),
            "average" | "avg" => Ok(SubtotalFn::Average),
            "min" => Ok(SubtotalFn::Min),
            "max" => Ok(SubtotalFn::Max),
            other => Err(format!(
                "subtotal function wants sum|count|average|min|max, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            SubtotalFn::Sum => "sum",
            SubtotalFn::Count => "count",
            SubtotalFn::Average => "average",
            SubtotalFn::Min => "min",
            SubtotalFn::Max => "max",
        }
    }
    pub fn apply(&self, values: &[f64]) -> f64 {
        match self {
            SubtotalFn::Sum => values.iter().sum(),
            SubtotalFn::Count => values.len() as f64,
            SubtotalFn::Average => {
                if values.is_empty() {
                    0.0
                } else {
                    values.iter().sum::<f64>() / values.len() as f64
                }
            }
            SubtotalFn::Min => values.iter().copied().fold(f64::INFINITY, f64::min),
            SubtotalFn::Max => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DataRow {
    pub label: String,
    pub group: String,
    pub value: f64,
}

impl DataRow {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.label, "row label", 120)?;
        valid_text(&self.group, "group key", 80)?;
        if !self.value.is_finite() || self.value.abs() > 1e15 {
            return Err(format!(
                "subtotals row {:?} value {} is not a bounded finite number; refusing",
                self.label, self.value
            ));
        }
        Ok(())
    }
    /// Spec: `label:group:value`.
    pub fn parse_spec(spec: &str) -> Result<DataRow, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 3 {
            return Err(format!("row spec {spec:?} wants label:group:value"));
        }
        let row = DataRow {
            label: parts[0].trim().to_string(),
            group: parts[1].trim().to_string(),
            value: parts[2]
                .trim()
                .parse()
                .map_err(|_| format!("row value wants a number, got {:?}", parts[2]))?,
        };
        row.validate()?;
        Ok(row)
    }
}

/// One outline group over a group key: level 1 is the
/// outermost; collapsed groups hide their detail rows in
/// the visible-row plan only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineGroup {
    pub group: String,
    pub level: u64,
    pub collapsed: bool,
}

impl OutlineGroup {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.group, "group key", 80)?;
        if self.level == 0 || self.level > MAX_LEVEL {
            return Err(format!(
                "outline level {} out of 1..={MAX_LEVEL}; refusing, not clamping",
                self.level
            ));
        }
        Ok(())
    }
    /// Spec: `group:level:collapsed(yes|no)`.
    pub fn parse_spec(spec: &str) -> Result<OutlineGroup, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 3 {
            return Err(format!("outline spec {spec:?} wants group:level:collapsed"));
        }
        let group = OutlineGroup {
            group: parts[0].trim().to_string(),
            level: parts[1]
                .trim()
                .parse()
                .map_err(|_| format!("outline level wants a number, got {:?}", parts[1]))?,
            collapsed: match parts[2].trim() {
                "yes" => true,
                "no" => false,
                other => return Err(format!("outline collapsed wants yes or no, got {other:?}")),
            },
        };
        group.validate()?;
        Ok(group)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SubtotalsBook {
    pub sheet: String,
    pub function: SubtotalFn,
    pub rows: Vec<DataRow>,
    pub outline: Vec<OutlineGroup>,
}

impl Default for SubtotalsBook {
    fn default() -> Self {
        SubtotalsBook {
            sheet: "sheet".into(),
            function: SubtotalFn::Sum,
            rows: Vec::new(),
            outline: Vec::new(),
        }
    }
}

impl SubtotalsBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.sheet, "sheet", 120)?;
        if self.rows.len() > MAX_ROWS {
            return Err(format!("already {MAX_ROWS} rows; refusing"));
        }
        if self.outline.len() > MAX_GROUPS {
            return Err(format!("already {MAX_GROUPS} outline groups; refusing"));
        }
        for row in &self.rows {
            row.validate()?;
        }
        let mut seen: Vec<String> = Vec::new();
        for group in &self.outline {
            group.validate()?;
            let key = group.group.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "outline group {:?} repeats; refusing a duplicate",
                    group.group
                ));
            }
            seen.push(key);
            if !self
                .rows
                .iter()
                .any(|r| r.group.eq_ignore_ascii_case(&group.group))
            {
                return Err(format!(
                    "outline group {:?} has no data rows; refusing to outline nothing",
                    group.group
                ));
            }
        }
        Ok(())
    }

    /// Specs: rows `label:group:value;...`, outline
    /// `group:level:collapsed;...` (may be empty).
    pub fn parse_spec(
        sheet: &str,
        function: &str,
        rows: &str,
        outline: &str,
    ) -> Result<SubtotalsBook, String> {
        let mut book = SubtotalsBook {
            sheet: sheet.trim().to_string(),
            function: if function.trim().is_empty() {
                SubtotalFn::Sum
            } else {
                SubtotalFn::parse(function)?
            },
            rows: Vec::new(),
            outline: Vec::new(),
        };
        for part in rows.split(';').filter(|p| !p.trim().is_empty()) {
            book.add_row(DataRow::parse_spec(part.trim())?)?;
        }
        for part in outline.split(';').filter(|p| !p.trim().is_empty()) {
            book.add_outline(OutlineGroup::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn add_row(&mut self, row: DataRow) -> Result<String, String> {
        row.validate()?;
        if self.rows.len() >= MAX_ROWS {
            return Err(format!("already {MAX_ROWS} rows; refusing"));
        }
        let line = format!("{} ({}) = {}", row.label, row.group, fmt_num(row.value));
        self.rows.push(row);
        Ok(line)
    }

    pub fn add_outline(&mut self, group: OutlineGroup) -> Result<String, String> {
        group.validate()?;
        if self
            .outline
            .iter()
            .any(|g| g.group.eq_ignore_ascii_case(&group.group))
        {
            return Err(format!(
                "outline group {:?} is already recorded; refusing a duplicate",
                group.group
            ));
        }
        if !self
            .rows
            .iter()
            .any(|r| r.group.eq_ignore_ascii_case(&group.group))
        {
            return Err(format!(
                "outline group {:?} has no data rows; refusing to outline nothing",
                group.group
            ));
        }
        if self.outline.len() >= MAX_GROUPS {
            return Err(format!("already {MAX_GROUPS} outline groups; refusing"));
        }
        let line = format!(
            "outline {:?} at level {}{}",
            group.group,
            group.level,
            if group.collapsed { " (collapsed)" } else { "" }
        );
        self.outline.push(group);
        // Cross-check against rows only when rows exist, so
        // decode order (rows first) and spec order agree.
        if !self.rows.is_empty() {
            self.validate()?;
        }
        Ok(line)
    }

    /// Group keys in first-appearance order with their
    /// subtotal under the book function.
    pub fn subtotals(&self) -> Vec<(String, usize, f64)> {
        let mut order: Vec<String> = Vec::new();
        for row in &self.rows {
            if !order.iter().any(|g| g.eq_ignore_ascii_case(&row.group)) {
                order.push(row.group.clone());
            }
        }
        order
            .into_iter()
            .map(|group| {
                let values: Vec<f64> = self
                    .rows
                    .iter()
                    .filter(|r| r.group.eq_ignore_ascii_case(&group))
                    .map(|r| r.value)
                    .collect();
                let total = self.function.apply(&values);
                (group, values.len(), total)
            })
            .collect()
    }

    pub fn grand_total(&self) -> f64 {
        let values: Vec<f64> = self.rows.iter().map(|r| r.value).collect();
        self.function.apply(&values)
    }

    /// Visible-row plan: detail rows of collapsed groups
    /// are hidden in the plan; subtotal rows always show.
    pub fn visible_plan(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (group, count, total) in self.subtotals() {
            let outline = self
                .outline
                .iter()
                .find(|g| g.group.eq_ignore_ascii_case(&group));
            let collapsed = outline.map(|g| g.collapsed).unwrap_or(false);
            let level = outline.map(|g| g.level).unwrap_or(1);
            if !collapsed {
                for row in self
                    .rows
                    .iter()
                    .filter(|r| r.group.eq_ignore_ascii_case(&group))
                {
                    lines.push(format!(
                        "{}  {} = {}",
                        "  ".repeat(level as usize),
                        row.label,
                        fmt_num(row.value)
                    ));
                }
            }
            lines.push(format!(
                "{}{} {} ({} row(s){}) = {}",
                "  ".repeat(level.saturating_sub(1) as usize),
                group,
                self.function.key(),
                count,
                if collapsed { ", collapsed" } else { "" },
                fmt_num(total)
            ));
        }
        lines.push(format!(
            "Grand {} = {} over {} row(s)",
            self.function.key(),
            fmt_num(self.grand_total()),
            self.rows.len()
        ));
        lines
    }

    /// Insert-subtotal-rows plan naming exact positions.
    /// Plan only: no sheet row is inserted.
    pub fn insert_plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Insert plan for sheet {:?} ({} by group):",
            self.sheet,
            self.function.key()
        )];
        let mut position = 0usize;
        for (group, count, total) in self.subtotals() {
            position += count;
            lines.push(format!(
                "  after sheet row {position}: insert {:?} {} subtotal = {}",
                group,
                self.function.key(),
                fmt_num(total)
            ));
            position += 1;
        }
        lines.push(format!(
            "  after sheet row {}: insert grand {} = {}",
            position,
            self.function.key(),
            fmt_num(self.grand_total())
        ));
        lines.push("Plan only: no sheet cells were read, inserted, hidden or rewritten.".into());
        lines
    }

    /// Record one outline group (agent/GUI write path).
    pub fn apply_add_outline(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let group = OutlineGroup::parse_spec(spec)?;
        let line = self.add_outline(group)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} on sheet {:?}.", self.sheet),
            "Model only: collapsing changes the visible-row plan, no sheet rows are hidden.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        format!(
            "subtotals: {:?} {} over {} row(s), {} group(s), {} outline group(s), grand {}",
            self.sheet,
            self.function.key(),
            self.rows.len(),
            self.subtotals().len(),
            self.outline.len(),
            fmt_num(self.grand_total())
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.rows.is_empty() {
            lines.push("No data rows recorded yet.".into());
        }
        lines.extend(self.visible_plan().into_iter().take(max));
        lines.push("Recorded model only: no sheet cells were read or rewritten.".into());
        lines
    }

    pub fn demo() -> SubtotalsBook {
        SubtotalsBook::parse_spec(
            "Sales",
            "sum",
            "Jan North:North:1200;Feb North:North:1350;Jan South:South:900;Feb South:South:975;Jan West:West:640",
            "North:1:no;South:1:yes",
        )
        .expect("demo subtotals book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-subtotals v1\n");
        out.push_str(&format!(
            "book: {}|{}\n",
            esc(&self.sheet),
            self.function.key()
        ));
        for r in &self.rows {
            out.push_str(&format!(
                "row: {}|{}|{}\n",
                esc(&r.label),
                esc(&r.group),
                r.value
            ));
        }
        for g in &self.outline {
            out.push_str(&format!(
                "outline: {}|{}|{}\n",
                esc(&g.group),
                g.level,
                if g.collapsed { "yes" } else { "no" }
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<SubtotalsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-subtotals v1") {
            return Err("subtotals file has an unknown header".into());
        }
        let mut book: Option<SubtotalsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("subtotals file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("subtotals record {line:?} is malformed"));
                }
                book = Some(SubtotalsBook {
                    sheet: unesc(parts[0])?,
                    function: SubtotalFn::parse(parts[1])?,
                    rows: Vec::new(),
                    outline: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("row: ") {
                let book = book
                    .as_mut()
                    .ok_or("subtotals row before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("subtotals record {line:?} is malformed"));
                }
                book.add_row(DataRow {
                    label: unesc(parts[0])?,
                    group: unesc(parts[1])?,
                    value: parts[2]
                        .parse()
                        .map_err(|_| "subtotals row value is malformed".to_string())?,
                })?;
            } else if let Some(rest) = line.strip_prefix("outline: ") {
                let book = book
                    .as_mut()
                    .ok_or("subtotals outline before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("subtotals record {line:?} is malformed"));
                }
                book.add_outline(OutlineGroup {
                    group: unesc(parts[0])?,
                    level: parts[1]
                        .parse()
                        .map_err(|_| "subtotals outline level is malformed".to_string())?,
                    collapsed: match parts[2] {
                        "yes" => true,
                        "no" => false,
                        other => {
                            return Err(format!("subtotals collapsed flag {other:?} is malformed"))
                        }
                    },
                })?;
            } else {
                return Err(format!("subtotals file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("subtotals file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub fn fmt_num(value: f64) -> String {
    if value == value.trunc() && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value:.2}")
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
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of subtotals file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in subtotals file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in subtotals file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "subtotals file is not UTF-8".to_string())
}

pub fn subtotals_path(dir: &Path) -> PathBuf {
    dir.join(SUBTOTALS_FILE)
}

pub fn load_subtotals(dir: &Path) -> Result<Option<SubtotalsBook>, String> {
    let path = subtotals_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "subtotals {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_SUBTOTALS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_SUBTOTALS_BYTES {
        return Err(format!("subtotals file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("subtotals file {} is not UTF-8", path.display()))?;
    SubtotalsBook::decode(&text).map(Some)
}

pub fn save_subtotals(dir: &Path, book: &SubtotalsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = subtotals_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "subtotals {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".subtotals.tmp-{}-{}",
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
    fn subtotals_grand_total_and_collapsed_plan() {
        let book = SubtotalsBook::demo();
        let subs = book.subtotals();
        assert_eq!(subs.len(), 3);
        assert_eq!(subs[0], ("North".to_string(), 2, 2550.0));
        assert_eq!(book.grand_total(), 5065.0);
        let plan = book.visible_plan().join("\n");
        assert!(
            plan.contains("South sum (2 row(s), collapsed) = 1875"),
            "{plan}"
        );
        assert!(
            !plan.contains("Jan South"),
            "collapsed detail hidden: {plan}"
        );
        assert!(plan.contains("Grand sum = 5065"), "{plan}");
        let insert = book.insert_plan().join("\n");
        assert!(insert.contains("after sheet row 2"), "{insert}");
        assert!(insert.contains("Plan only"), "{insert}");
        let avg = SubtotalsBook::parse_spec("S", "average", "a:G:10;b:G:20", "").unwrap();
        assert_eq!(avg.grand_total(), 15.0);
    }

    #[test]
    fn duplicates_levels_and_orphan_outline_refuse() {
        let mut book = SubtotalsBook::demo();
        assert!(book.apply_add_outline("North:2:no").is_err());
        assert!(book.apply_add_outline("West:9:no").is_err());
        assert!(
            book.apply_add_outline("East:1:no").is_err(),
            "no rows for East"
        );
        book.apply_add_outline("West:1:yes").unwrap();
        assert!(DataRow::parse_spec("x:G:notanumber").is_err());
        assert!(SubtotalFn::parse("median").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SubtotalsBook::demo();
        assert_eq!(SubtotalsBook::decode(&book.encode()).unwrap(), book);
        assert!(SubtotalsBook::decode("nope\n").is_err());
        assert!(SubtotalsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-subtotals-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_subtotals(&dir).unwrap(), None);
        save_subtotals(&dir, &book).unwrap();
        assert_eq!(load_subtotals(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(subtotals_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(subtotals_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, subtotals_path(&dir)).unwrap();
            assert!(load_subtotals(&dir).is_err());
            assert!(save_subtotals(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
