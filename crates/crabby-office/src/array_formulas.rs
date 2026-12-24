//! Sheets array formulas manager (Leap-47): recorded model shared by GUI, CLI and agent verbs.
//! Partial-base audit: base existed, this manager layer was absent.
//! Honest scope: recorded model only; no cell was read and no formula was evaluated. Strict atomic 0600 sidecar; bounds/duplicates refuse, never clamp; secret-shaped refused.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;
fn valid_text(t: &str, w: &str, m: usize) -> Result<(), String> {
    if t.trim().is_empty() || t.trim() != t {
        return Err(format!("{w} is empty or padded"));
    }
    if t.chars().count() > m {
        return Err(format!("{w} over {m} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if t.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{w} holds control or separator characters"));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let l: String = t
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for x in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if l.contains(x) {
            return Err(format!(
                "{w} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(p) = l.find(marker) {
            let a = l[p + marker.len()..].split('/').next().unwrap_or("");
            if a.contains('@') || a.contains("%40") {
                return Err(format!("{w} carries URL credentials; refusing"));
            }
        }
    }
    Ok(())
}
fn num(t: &str, w: &str) -> Result<u64, String> {
    // Canonical decimal only (after spec-field trimming):
    // no sign, no leading zeros -- "+7"/"007" are not shapes
    // the writer emits and must not alias the same value.
    let t = t.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) || (t.len() > 1 && t.starts_with('0'))
    {
        return Err(format!("{w} wants a number, got {t:?}"));
    }
    t.parse()
        .map_err(|_| format!("{w} wants a number, got {t:?}"))
}
#[allow(dead_code)]
fn inum(t: &str, w: &str) -> Result<i64, String> {
    let t = t.trim();
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || t == "-0"
    {
        return Err(format!("{w} wants a whole number, got {t:?}"));
    }
    t.parse()
        .map_err(|_| format!("{w} wants a whole number, got {t:?}"))
}
fn esc(t: &str) -> String {
    t.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(t: &str) -> Result<String, String> {
    // Only the escapes `esc` emits, in canonical uppercase:
    // a percent-escape of an ordinary byte (%50 = 'P') or a
    // lowercase/foreign escape is a spliced file, not ours.
    let b = t.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let code = t.get(i + 1..i + 3).ok_or("bad escape")?;
            o.push(match code {
                "25" => b'%',
                "7C" => b'|',
                "0A" => b'\n',
                "0D" => b'\r',
                _ => return Err("bad escape".into()),
            });
            i += 3
        } else {
            o.push(b[i]);
            i += 1
        }
    }
    String::from_utf8(o).map_err(|_| "not UTF-8".into())
}
fn one_of(v: &str, a: &[&str], w: &str) -> Result<(), String> {
    if a.contains(&v) {
        Ok(())
    } else {
        Err(format!("{w} {v:?} wants one of {}; refusing", a.join("|")))
    }
}
fn bounded(v: u64, m: u64, w: &str) -> Result<(), String> {
    if v > m {
        Err(format!("{w} {v} over {m}; refusing"))
    } else {
        Ok(())
    }
}
#[allow(dead_code)]
fn yes_no(v: &str, w: &str) -> Result<bool, String> {
    match v {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{w} {v:?} wants yes|no; refusing")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrayFormula {
    pub cell: String,
    pub formula: String,
    pub rows: u64,
    pub cols: u64,
    pub spill: bool,
    pub state: String,
}
impl ArrayFormula {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.cell, "array cell", 16)?;
        valid_text(&self.formula, "array formula", 200)?;
        one_of(&self.state, &["active", "stale", "blocked"], "array state")?;
        // Exact A1 grammar: 1-3 column letters (<= XFD) and a
        // canonical row (1..=1048576, no leading zero). "B 2",
        // "B2x9" and "ZZZZ99999999" are not cell references.
        let split = self
            .cell
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(self.cell.len());
        let (col, row) = self.cell.split_at(split);
        let col_ok = (1..=3).contains(&col.len())
            && col.chars().all(|c| c.is_ascii_alphabetic())
            && col.chars().fold(0u32, |a, c| {
                a * 26 + (c.to_ascii_uppercase() as u32 - 'A' as u32 + 1)
            }) <= 16384;
        let row_ok = !row.is_empty()
            && row.bytes().all(|b| b.is_ascii_digit())
            && !row.starts_with('0')
            && row.parse::<u32>().is_ok_and(|r| r <= 1_048_576);
        if !col_ok || !row_ok {
            return Err(format!(
                "array cell {:?} wants a cell reference like B2; refusing",
                self.cell
            ));
        }
        if self.rows == 0 || self.cols == 0 {
            return Err("array rows/cols must be positive; refusing".into());
        }
        bounded(self.rows, 100000, "array rows")?;
        bounded(self.cols, 10000, "array cols")?;
        if self.formula.len() < 2 || !self.formula.starts_with('=') {
            return Err(format!(
                "array formula {} must start with =; refusing",
                self.cell
            ));
        }
        Ok(())
    }
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!("array_formulas spec {spec:?} wants cell|formula-label|rows|cols|spill yes/no|state(active|stale|blocked)"));
        }
        let e = Self {
            cell: p[0].trim().into(),
            formula: p[1].trim().into(),
            rows: num(p[2], "array rows")?,
            cols: num(p[3], "array cols")?,
            spill: yes_no(p[4].trim(), "array spill")?,
            state: p[5].trim().into(),
        };
        e.validate()?;
        Ok(e)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.cell,
            self.formula,
            self.rows,
            self.cols,
            if self.spill { "yes" } else { "no" },
            self.state
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} {} over {}x{} ({} cell(s)) spill {}, {}",
            self.cell,
            self.formula,
            self.rows,
            self.cols,
            self.rows * self.cols,
            if self.spill { "yes" } else { "no" },
            self.state
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrayFormulasBook {
    pub owner: String,
    pub header: u64,
    pub entries: Vec<ArrayFormula>,
}
impl Default for ArrayFormulasBook {
    fn default() -> Self {
        Self {
            owner: "sheet".into(),
            header: 0,
            entries: Vec::new(),
        }
    }
}
impl ArrayFormulasBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.owner, "array_formulas owner", 120)?;
        bounded(self.header, 1000000, "max_cells")?;
        if self.entries.len() > MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i]
                .iter()
                .any(|x| x.cell.to_lowercase() == e.cell.to_lowercase())
            {
                return Err(format!(
                    "array_formulas {} recorded twice; refusing duplicate",
                    e.cell
                ));
            }
        }
        Ok(())
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let e = ArrayFormula::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err("too many entries; refusing".into());
        }
        if self
            .entries
            .iter()
            .any(|x| x.cell.to_lowercase() == e.cell.to_lowercase())
        {
            return Err(format!(
                "array_formulas {} already recorded; refusing duplicate",
                e.cell
            ));
        }
        self.validate()?;
        let l = e.line();
        self.entries.push(e);
        if let Err(err) = self.validate() {
            self.entries.pop();
            return Err(err);
        }
        Ok(l)
    }
    pub fn parse_spec(owner: &str, header: &str, entries: &str) -> Result<Self, String> {
        let mut b = Self {
            owner: owner.trim().into(),
            ..Default::default()
        };
        if !header.trim().is_empty() {
            b.header = num(header, "max_cells")?
        }
        for p in entries.split(';').filter(|p| !p.trim().is_empty()) {
            b.record_entry(p.trim())?;
        }
        b.validate()?;
        Ok(b)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix("state:") {
            let (k, v) = rest
                .rsplit_once(':')
                .ok_or("state step wants state:<key>:<state>")?;
            self.validate()?;
            let e = self
                .entries
                .iter_mut()
                .find(|e| e.cell == k)
                .ok_or_else(|| format!("no array_formulas {k} recorded; refusing"))?;
            let original = e.clone();
            let mut c = e.clone();
            c.state = v.trim().into();
            c.validate()?;
            *e = c;
            let l = e.line();
            if let Err(err) = self.validate() {
                if let Some(e) = self.entries.iter_mut().find(|e| e.cell == k) {
                    *e = original;
                }
                return Err(err);
            }
            return Ok(vec![
                format!("Updated {l} in {:?}.", self.owner),
                "Recorded model only: no cell was read and no formula was evaluated.".into(),
            ]);
        }
        let l = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {l} in {:?}.", self.owner),
            "Recorded model only: no cell was read and no formula was evaluated.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&ArrayFormula> {
        let mut v: Vec<_> = self.entries.iter().collect();
        v.sort_by(|a, b| a.cell.cmp(&b.cell));
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut l = Vec::new();
        if self.entries.is_empty() {
            l.push("empty: no array_formulas entries recorded".into())
        }
        for e in self.ordered() {
            if e.state == "blocked" {
                l.push(format!(
                    "blocked: array formula {} spill range is obstructed",
                    e.cell
                ))
            }
            if e.state == "stale" {
                l.push(format!(
                    "stale: array formula {} needs recalculation",
                    e.cell
                ))
            }
            if self.header == 0 {
                l.push(format!(
                    "oversize: array formula {} has no max_cells cap recorded",
                    e.cell
                ))
            }
            if self.header > 0 && e.rows * e.cols > self.header {
                l.push(format!(
                    "oversize: array formula {} covers {} cell(s) over {}",
                    e.cell,
                    e.rows * e.cols,
                    self.header
                ))
            }
            if !e.spill && (e.rows > 1 || e.cols > 1) {
                l.push(format!(
                    "no-spill: array formula {} result is truncated to one cell",
                    e.cell
                ))
            }
        }
        if l.is_empty() {
            l.push(format!(
                "Sheets array formulas manager audit clean: {} entr(ies).",
                self.entries.len()
            ))
        }
        l
    }
    pub fn plan(&self) -> Vec<String> {
        let mut l = vec![format!(
            "Sheets array formulas manager plan for {:?}:",
            self.owner
        )];
        for e in self.ordered() {
            l.push(format!(
                "  evaluate {} at {} into {}x{} {}",
                e.formula,
                e.cell,
                e.rows,
                e.cols,
                if e.spill {
                    "spill range"
                } else {
                    "single cell"
                }
            ))
        }
        l.push("Plan only: no cell was read and no formula was evaluated.".into());
        l
    }
    pub fn summary(&self) -> String {
        format!(
            "array_formulas: {:?}, {} entr(ies), max_cells {}",
            self.owner,
            self.entries.len(),
            self.header
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut l = vec![self.summary()];
        l.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        l.extend(self.findings().into_iter().take(max));
        l.extend(self.plan().into_iter().take(max));
        l.push("Recorded model only: no cell was read and no formula was evaluated.".into());
        l
    }
    pub fn demo() -> Self {
        Self::parse_spec("Budget","100","B2|=SEQUENCE(10)|10|1|yes|active;D2|=A1:A9*B1:B9|9|1|no|active;F2|=UNIQUE(A1:A500)|200|3|yes|blocked").expect("demo array_formulas valid")
    }
    pub fn encode(&self) -> String {
        let mut o = String::from("crabby-office-array_formulas v1\n");
        o.push_str(&format!("book: {}|{}\n", esc(&self.owner), self.header));
        for e in &self.entries {
            o.push_str(&format!("entry: {}\n", esc(&e.spec())))
        }
        o
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-array_formulas v1") {
            return Err("array_formulas file has an unknown header".into());
        }
        let mut book: Option<Self> = None;
        for line in lines {
            if let Some(r) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("repeated book record".into());
                }
                let p: Vec<&str> = r.split('|').collect();
                if p.len() != 2 {
                    return Err("malformed book record".into());
                }
                book = Some(Self {
                    owner: unesc(p[0])?,
                    header: num(p[1], "max_cells")?,
                    entries: Vec::new(),
                })
            } else if let Some(r) = line.strip_prefix("entry: ") {
                book.as_mut()
                    .ok_or("entry before book")?
                    .record_entry(&unesc(r)?)?;
            } else {
                return Err(format!("unknown record {line:?}"));
            }
        }
        let b = book.ok_or("no book record")?;
        b.validate()?;
        if !text.ends_with('\n') || text.contains('\r') || b.encode() != text {
            return Err("non-canonical file shape; refusing".into());
        }
        Ok(b)
    }
}
pub const FILE: &str = "array-formulas.txt";
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}
pub fn load(dir: &Path) -> Result<Option<ArrayFormulasBook>, String> {
    let p = path(dir);
    let m = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(format!(
            "{} is not a regular non-symlink file; refusing",
            p.display()
        ));
    }
    let f = fs::File::open(&p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_BYTES {
        return Err("file too large".into());
    }
    ArrayFormulasBook::decode(&String::from_utf8(buf).map_err(|_| "not UTF-8".to_string())?)
        .map(Some)
}
pub fn save(dir: &Path, book: &ArrayFormulasBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let p = path(dir);
    if let Ok(m) = fs::symlink_metadata(&p) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err("refusing to overwrite non-regular file".into());
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static C: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".array_formulas.tmp-{}-{}",
        std::process::id(),
        C.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &p) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(p)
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
    fn demo_audit_plan_steps() {
        let mut b = ArrayFormulasBook::demo();
        let f = b.findings().join("\n");
        assert!(f.contains("blocked: array formula F2"), "{f}");
        assert!(b.plan().len() > 2);
        let k = b.entries[0].cell.clone();
        let st = b.entries[0].state.clone();
        b.apply_record(&format!("state:{k}:{st}")).unwrap();
        assert!(b.apply_record(&b.entries[0].spec()).is_err());
    }
    #[test]
    fn bounds_refuse() {
        assert!(ArrayFormulasBook::parse_spec("S", "0", "2B|=X|1|1|yes|active").is_err());
        assert!(ArrayFormulasBook::parse_spec("password=x", "", "").is_err());
    }
    #[test]
    fn persistence_0600() {
        let b = ArrayFormulasBook::demo();
        assert_eq!(ArrayFormulasBook::decode(&b.encode()).unwrap(), b);
        assert!(ArrayFormulasBook::decode("nope\n").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-array_formulas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir).unwrap(), None);
        save(&dir, &b).unwrap();
        assert_eq!(load(&dir).unwrap(), Some(b));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let t = dir.join("else.txt");
            fs::write(&t, "x").unwrap();
            fs::remove_file(path(&dir)).unwrap();
            std::os::unix::fs::symlink(&t, path(&dir)).unwrap();
            assert!(load(&dir).is_err());
            assert!(save(&dir, &ArrayFormulasBook::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
