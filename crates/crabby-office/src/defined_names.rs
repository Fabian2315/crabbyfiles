//! Sheets defined-names manager (Leap-41): manager and
//! audit surface over recorded defined names (name, sheet,
//! reference, workbook/sheet scope, recorded formula-use
//! count, comment), shared by the Sheets panel, the
//! `--defined-names` CLI and the `sheets_defined_names` /
//! `sheets_defined_names_record` agent verbs.
//!
//! What existed before: the sheet model itself defines,
//! deletes and renames names (`Sheet::define_name` /
//! `delete_name` / `rename_name`, name validation in
//! `valid_defined_name`) and the inspector shows name chips.
//! What was missing, and what this adds, is the manager
//! layer: a recorded inventory with scope, use counts,
//! unused/overlap/oversized-range audit findings and a
//! delete plan naming exact targets.
//!
//! Honest scope: this is a recorded model over supplied
//! entries. No sheet cells or formulas are read, renamed
//! or rewritten here; deleting in this book records the
//! manager decision only. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const DEFINED_NAMES_FILE: &str = "defined-names.txt";
pub const MAX_DEFINED_NAMES_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
pub const MAX_COL: u64 = 16_384;
pub const MAX_ROW: u64 = 1_048_576;
pub const LARGE_RANGE_CELLS: u64 = 10_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("defined names {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("defined names {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("defined names {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "defined names {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameScope {
    Workbook,
    Sheet,
}

impl NameScope {
    pub fn parse(text: &str) -> Result<NameScope, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "workbook" => Ok(NameScope::Workbook),
            "sheet" => Ok(NameScope::Sheet),
            other => Err(format!(
                "defined name scope wants workbook|sheet, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            NameScope::Workbook => "workbook",
            NameScope::Sheet => "sheet",
        }
    }
}

/// Parse `A1` or `A1:B9` into (lo_col, lo_row, hi_col,
/// hi_row), 1-based. Out-of-grid references refuse.
pub fn parse_reference(text: &str) -> Result<(u64, u64, u64, u64), String> {
    let cell = |part: &str| -> Result<(u64, u64), String> {
        let part = part.trim().trim_start_matches('$');
        let split = part
            .find(|c: char| c.is_ascii_digit())
            .ok_or_else(|| format!("reference {text:?} is not a cell or range"))?;
        let (letters, digits) = part.split_at(split);
        let digits = digits.trim_start_matches('$');
        if letters.is_empty()
            || letters.len() > 3
            || !letters.chars().all(|c| c.is_ascii_alphabetic())
            || digits.is_empty()
            || !digits.chars().all(|c| c.is_ascii_digit())
        {
            return Err(format!("reference {text:?} is not a cell or range"));
        }
        let mut col: u64 = 0;
        for c in letters.chars() {
            col = col * 26 + (c.to_ascii_uppercase() as u64 - 'A' as u64 + 1);
        }
        let row: u64 = digits
            .parse()
            .map_err(|_| format!("reference {text:?} row is malformed"))?;
        if col == 0 || col > MAX_COL || row == 0 || row > MAX_ROW {
            return Err(format!(
                "reference {text:?} is outside the {MAX_COL}x{MAX_ROW} grid; refusing, not clamping"
            ));
        }
        Ok((col, row))
    };
    match text.split_once(':') {
        Some((a, b)) => {
            let (c1, r1) = cell(a)?;
            let (c2, r2) = cell(b)?;
            Ok((c1.min(c2), r1.min(r2), c1.max(c2), r1.max(r2)))
        }
        None => {
            let (c, r) = cell(text)?;
            Ok((c, r, c, r))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameEntry {
    pub name: String,
    pub sheet: String,
    pub reference: String,
    pub scope: NameScope,
    pub uses: u64,
    pub comment: String,
}

impl NameEntry {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::sheet::valid_defined_name(&self.name) {
            return Err(format!("{:?} is not a valid defined name", self.name));
        }
        valid_text(&self.sheet, "sheet", 120)?;
        parse_reference(&self.reference)?;
        if self.uses > 1_000_000 {
            return Err(format!(
                "defined name {:?} use count {} over 1000000; refusing",
                self.name, self.uses
            ));
        }
        if !self.comment.is_empty() {
            valid_text(&self.comment, "comment", 200)?;
        }
        Ok(())
    }
    /// Spec: `name|sheet|reference|scope|uses|comment`
    /// (comment may be empty).
    pub fn parse_spec(spec: &str) -> Result<NameEntry, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 6 {
            return Err(format!(
                "defined name spec {spec:?} wants name|sheet|reference|scope|uses|comment"
            ));
        }
        let entry = NameEntry {
            name: parts[0].trim().to_string(),
            sheet: parts[1].trim().to_string(),
            reference: parts[2].trim().to_ascii_uppercase(),
            scope: NameScope::parse(parts[3])?,
            uses: parts[4]
                .trim()
                .parse()
                .map_err(|_| format!("defined name uses wants a number, got {:?}", parts[4]))?,
            comment: parts[5].trim().to_string(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn cells(&self) -> u64 {
        let (c1, r1, c2, r2) = parse_reference(&self.reference).unwrap_or((1, 1, 1, 1));
        (c2 - c1 + 1) * (r2 - r1 + 1)
    }
    pub fn line(&self) -> String {
        format!(
            "{} = {}!{} ({} scope, {} use(s), {} cell(s))",
            self.name,
            self.sheet,
            self.reference,
            self.scope.key(),
            self.uses,
            self.cells()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinedNamesBook {
    pub workbook: String,
    pub entries: Vec<NameEntry>,
}

impl Default for DefinedNamesBook {
    fn default() -> Self {
        DefinedNamesBook {
            workbook: "workbook".into(),
            entries: Vec::new(),
        }
    }
}

impl DefinedNamesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.workbook, "workbook", 120)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} defined names; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for entry in &self.entries {
            entry.validate()?;
            let key = format!(
                "{}|{}|{}",
                entry.name.to_ascii_lowercase(),
                entry.scope.key(),
                if entry.scope == NameScope::Sheet {
                    entry.sheet.to_ascii_lowercase()
                } else {
                    String::new()
                }
            );
            if seen.contains(&key) {
                return Err(format!(
                    "defined name {:?} ({}) repeats; refusing a duplicate",
                    entry.name,
                    entry.scope.key()
                ));
            }
            seen.push(key);
        }
        Ok(())
    }

    /// Specs: entries `name|sheet|reference|scope|uses|comment;...`
    pub fn parse_spec(workbook: &str, entries: &str) -> Result<DefinedNamesBook, String> {
        let mut book = DefinedNamesBook {
            workbook: workbook.trim().to_string(),
            entries: Vec::new(),
        };
        for part in entries.split(';').filter(|p| !p.trim().is_empty()) {
            book.record(NameEntry::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn record(&mut self, entry: NameEntry) -> Result<String, String> {
        entry.validate()?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} defined names; refusing"));
        }
        if self.entries.iter().any(|e| {
            e.name.eq_ignore_ascii_case(&entry.name)
                && e.scope == entry.scope
                && (entry.scope == NameScope::Workbook
                    || e.sheet.eq_ignore_ascii_case(&entry.sheet))
        }) {
            return Err(format!(
                "defined name {:?} ({}) is already recorded; refusing a duplicate",
                entry.name,
                entry.scope.key()
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }

    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        // Transactional: run on a candidate clone and swap
        // in only on success, so a record refused by
        // book-level validation leaves the book unchanged
        // instead of sticking the pushed entry.
        let mut candidate = self.clone();
        let lines = candidate.apply_record_candidate(spec)?;
        *self = candidate;
        Ok(lines)
    }

    fn apply_record_candidate(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let entry = NameEntry::parse_spec(spec)?;
        let line = self.record(entry)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in workbook {:?}.", self.workbook),
            "Manager model only: no sheet name was created and no formula was rewritten.".into(),
        ])
    }

    /// Delete plan + recorded delete of one exact name.
    /// Unknown names refuse; a name still in use refuses
    /// unless the caller names it with `force:` prefix in
    /// the spec, so the approver sees the exact target.
    pub fn apply_delete(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let (force, name) = match spec.trim().strip_prefix("force:") {
            Some(rest) => (true, rest.trim()),
            None => (false, spec.trim()),
        };
        let pos = self
            .entries
            .iter()
            .position(|e| e.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no defined name {name:?} recorded; refusing"))?;
        let entry = self.entries[pos].clone();
        if entry.uses > 0 && !force {
            return Err(format!(
                "defined name {:?} still has {} recorded use(s); refusing without force:{name}",
                entry.name, entry.uses
            ));
        }
        self.entries.remove(pos);
        Ok(vec![
            format!(
                "Deleted {} from workbook {:?} ({} recorded use(s)).",
                entry.line(),
                self.workbook,
                entry.uses
            ),
            "Manager model only: sheet formulas were not rewritten; they would show #NAME? in the sheet model.".into(),
        ])
    }

    /// Audit findings: unused names, oversized ranges and
    /// overlapping references on the same sheet.
    pub fn audit_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for entry in &self.entries {
            if entry.uses == 0 {
                lines.push(format!(
                    "unused: {} has no recorded formula uses",
                    entry.name
                ));
            }
            if entry.cells() > LARGE_RANGE_CELLS {
                lines.push(format!(
                    "large: {} covers {} cells (over {LARGE_RANGE_CELLS})",
                    entry.name,
                    entry.cells()
                ));
            }
        }
        for i in 0..self.entries.len() {
            for j in (i + 1)..self.entries.len() {
                let (a, b) = (&self.entries[i], &self.entries[j]);
                if !a.sheet.eq_ignore_ascii_case(&b.sheet) {
                    continue;
                }
                let (ac1, ar1, ac2, ar2) = parse_reference(&a.reference).unwrap_or((1, 1, 1, 1));
                let (bc1, br1, bc2, br2) = parse_reference(&b.reference).unwrap_or((1, 1, 1, 1));
                if ac1 <= bc2 && bc1 <= ac2 && ar1 <= br2 && br1 <= ar2 {
                    lines.push(format!(
                        "overlap: {} ({}) overlaps {} ({}) on {}",
                        a.name, a.reference, b.name, b.reference, a.sheet
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push("Audit clean: every name is used, bounded and non-overlapping.".into());
        }
        lines
    }

    pub fn summary(&self) -> String {
        let unused = self.entries.iter().filter(|e| e.uses == 0).count();
        format!(
            "defined names: {:?} {} name(s), {} unused, {} total recorded use(s)",
            self.workbook,
            self.entries.len(),
            unused,
            self.entries.iter().map(|e| e.uses).sum::<u64>()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.entries.is_empty() {
            lines.push("No defined names recorded yet.".into());
        }
        for entry in self.entries.iter().take(max) {
            lines.push(entry.line());
        }
        lines.extend(self.audit_lines().into_iter().take(max));
        lines.push(
            "Recorded manager model only: no sheet cells or formulas were read or rewritten."
                .into(),
        );
        lines
    }

    pub fn demo() -> DefinedNamesBook {
        DefinedNamesBook::parse_spec(
            "Sales 2026",
            "Revenue|Sales|B2:B13|workbook|14|monthly revenue;TaxRate|Sales|D1|workbook|9|;OldPromo|Promo|A1:C40|sheet|0|legacy;RegionList|Sales|A2:A13|workbook|3|",
        )
        .expect("demo defined names book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-defined-names v1\n");
        out.push_str(&format!("book: {}\n", esc(&self.workbook)));
        for e in &self.entries {
            out.push_str(&format!(
                "name: {}|{}|{}|{}|{}|{}\n",
                esc(&e.name),
                esc(&e.sheet),
                esc(&e.reference),
                e.scope.key(),
                e.uses,
                esc(&e.comment)
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<DefinedNamesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-defined-names v1") {
            return Err("defined names file has an unknown header".into());
        }
        let mut book: Option<DefinedNamesBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("defined names file repeats the book record".into());
                }
                book = Some(DefinedNamesBook {
                    workbook: unesc(rest)?,
                    entries: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("name: ") {
                let book = book
                    .as_mut()
                    .ok_or("defined names entry before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 6 {
                    return Err(format!("defined names record {line:?} is malformed"));
                }
                book.record(NameEntry {
                    name: unesc(parts[0])?,
                    sheet: unesc(parts[1])?,
                    reference: unesc(parts[2])?,
                    scope: NameScope::parse(parts[3])?,
                    uses: parts[4]
                        .parse()
                        .map_err(|_| "defined names uses is malformed".to_string())?,
                    comment: unesc(parts[5])?,
                })?;
            } else {
                return Err(format!("defined names file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("defined names file has no book record")?;
        book.validate()?;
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
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of defined names file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in defined names file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in defined names file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "defined names file is not UTF-8".to_string())
}

pub fn defined_names_path(dir: &Path) -> PathBuf {
    dir.join(DEFINED_NAMES_FILE)
}

pub fn load_defined_names(dir: &Path) -> Result<Option<DefinedNamesBook>, String> {
    let path = defined_names_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "defined names {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_DEFINED_NAMES_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_DEFINED_NAMES_BYTES {
        return Err(format!(
            "defined names file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("defined names file {} is not UTF-8", path.display()))?;
    DefinedNamesBook::decode(&text).map(Some)
}

pub fn save_defined_names(dir: &Path, book: &DefinedNamesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = defined_names_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "defined names {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".defined-names.tmp-{}-{}",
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
    fn manager_audit_finds_unused_and_overlap() {
        let book = DefinedNamesBook::demo();
        let audit = book.audit_lines().join("\n");
        assert!(audit.contains("unused: OldPromo"), "{audit}");
        assert!(
            book.summary().contains("4 name(s), 1 unused"),
            "{}",
            book.summary()
        );
        let overlap =
            DefinedNamesBook::parse_spec("W", "Alpha|S|A1:B9|workbook|1|;Beta|S|B5:C9|workbook|2|")
                .unwrap();
        assert!(overlap.audit_lines().join("\n").contains("overlap: Alpha"));
        assert_eq!(parse_reference("B2:B13").unwrap(), (2, 2, 2, 13));
        assert!(
            parse_reference("XFE1").is_err(),
            "past column bound refuses"
        );
        assert!(parse_reference("A1048577").is_err());
        assert!(parse_reference("A0").is_err());
    }

    #[test]
    fn duplicates_invalid_and_delete_guards_refuse() {
        let mut book = DefinedNamesBook::demo();
        assert!(book
            .apply_record("Revenue|Sales|C1:C9|workbook|1|")
            .is_err());
        assert!(
            book.apply_record("A1|Sales|C1|workbook|1|").is_err(),
            "cell-like name"
        );
        assert!(book.apply_record("NewName|Sales|C1|global|1|").is_err());
        assert!(book
            .apply_record("NewName|Sales|C1|workbook|1|password=hunter2")
            .is_err());
        assert!(book.apply_delete("Revenue").is_err(), "in use, no force");
        assert!(book.apply_delete("Missing").is_err());
        book.apply_delete("OldPromo").unwrap();
        book.apply_delete("force:Revenue").unwrap();
        assert_eq!(book.entries.len(), 2);
    }

    #[test]
    fn refused_record_on_invalid_workbook_leaves_book_unchanged() {
        let mut book = DefinedNamesBook::demo();
        book.workbook = " Sales 2026".into();
        let before = book.clone();
        assert!(book.apply_record("NewName|Sales|C1|workbook|1|").is_err());
        assert_eq!(book, before, "refused record must not stick");
    }

    #[test]
    fn refused_record_on_duplicate_book_leaves_book_unchanged() {
        let mut book = DefinedNamesBook::demo();
        let dup = book.entries[0].clone();
        book.entries.push(dup);
        let before = book.clone();
        assert!(book.apply_record("NewName|Sales|C1|workbook|1|").is_err());
        assert_eq!(book, before, "refused record must not stick");
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DefinedNamesBook::demo();
        assert_eq!(DefinedNamesBook::decode(&book.encode()).unwrap(), book);
        assert!(DefinedNamesBook::decode("nope\n").is_err());
        assert!(DefinedNamesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!(
            "crabby-office-defined-names-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_defined_names(&dir).unwrap(), None);
        save_defined_names(&dir, &book).unwrap();
        assert_eq!(load_defined_names(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(defined_names_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(defined_names_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, defined_names_path(&dir)).unwrap();
            assert!(load_defined_names(&dir).is_err());
            assert!(save_defined_names(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
