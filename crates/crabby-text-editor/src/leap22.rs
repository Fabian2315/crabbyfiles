//! Leap-22: BibTeX (parse/macros/crossref/authors/DOI/validate/dedupe/
//! sort/serialise/cite) and logs (syslog/RFC 5424/Apache/logfmt/JSON/
//! generic, histograms/fingerprints/bursts/filter/summary). No `.bst` or
//! timezone database (naive = UTC); caps (`MAX_*`) bound hostile input,
//! parsing is iterative and malformed input collects diagnostics.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
pub const MAX_INPUT_BYTES: usize = 1_048_576;
pub const MAX_BIB_ENTRIES: usize = 4_096;
pub const MAX_FIELDS_PER_ENTRY: usize = 128;
pub const MAX_FIELD_VALUE_BYTES: usize = 16_384;
pub const MAX_BRACE_DEPTH: usize = 32;
pub const MAX_MACROS: usize = 1_024;
pub const MAX_AUTHORS: usize = 256;
pub const MAX_LOG_LINES: usize = 20_000;
pub const MAX_LOG_LINE_BYTES: usize = 16_384;
pub const MAX_LOG_FIELDS: usize = 128;
pub const MAX_OUTPUT_BYTES: usize = 262_144;
pub const MAX_TIME_BUCKETS: usize = 100_000;
type Pairs = Vec<(String, String)>;
type Diags = Vec<Leap22Error>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leap22Error {
    pub offset: usize,
    pub message: String,
}
fn err(offset: usize, message: impl Into<String>) -> Leap22Error {
    Leap22Error {
        offset,
        message: message.into(),
    }
}
impl fmt::Display for Leap22Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at byte {}: {}", self.offset, self.message)
    }
}
impl std::error::Error for Leap22Error {}
fn check_input(input: &str) -> Result<(), Leap22Error> {
    if input.len() <= MAX_INPUT_BYTES {
        return Ok(());
    }
    Err(err(
        MAX_INPUT_BYTES,
        format!("input {} bytes over cap", input.len()),
    ))
}
fn truncate_to(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
fn cap_output(mut s: String) -> String {
    s.truncate(truncate_to(&s, MAX_OUTPUT_BYTES).len());
    s
}
fn collapse_ws(s: &str) -> String {
    // Fast path: already collapsed ASCII (single spaces, no
    // other whitespace, no leading/trailing space) is its
    // own collapse. split_whitespace+join over a long field
    // was a measurable per-entry cost in sort_entries'
    // surname extraction (proof19); the `contains` probes
    // are memchr-backed. Non-ASCII falls through, since
    // Unicode whitespace is not just the ASCII set.
    if s.is_ascii()
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
        && !s.contains('\t')
        && !s.contains('\n')
        && !s.contains('\u{b}')
        && !s.contains('\u{c}')
        && !s.contains('\r')
    {
        return s.to_string();
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn epoch_utc(year: i64, month: u32, day: u32, h: u32, m: u32, s: u32) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        .get(month.wrapping_sub(1) as usize)
        .copied()
        .unwrap_or(0)
        + if month == 2 && is_leap { 1 } else { 0 };
    if !(0..=9999).contains(&year) || day == 0 || day > dim || h > 23 || m > 59 || s > 59 {
        return None;
    }
    let y1 = year - 1;
    let cum = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let days = 365 * y1 + y1 / 4 - y1 / 100 + y1 / 400 + cum[(month - 1) as usize] + day as i64 - 1
        + if month > 2 && is_leap { 1 } else { 0 };
    let secs = h as i64 * 3600 + m as i64 * 60 + s as i64;
    (days - 719_162).checked_mul(86_400)?.checked_add(secs)
}
fn month_from_name(name: &str) -> Option<u32> {
    // Exact 3-letter match: searching a concatenated string
    // matched boundary-crossing fragments ("nfe" -> a month).
    let lower = name.get(..3)?.to_ascii_lowercase();
    [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|&m| m == lower)
    .map(|i| i as u32 + 1)
}
fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    // Strict fields (proof20: `12:00:5x` parsed by
    // taking leading digits and ignoring the rest, and a
    // leap second 60 was silently clamped to 59).
    fn field(text: &str) -> Option<u32> {
        if text.is_empty() || text.len() > 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    }
    let p: Vec<&str> = s.split(':').collect();
    if !(2..=3).contains(&p.len()) {
        return None;
    }
    let raw = p.get(2).copied().unwrap_or("0");
    let (sec_text, frac) = match raw.split_once('.') {
        Some((sec, frac)) => (sec, Some(frac)),
        None => (raw, None),
    };
    if let Some(frac) = frac {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let (h, m, sec) = (field(p[0])?, field(p[1])?, field(sec_text)?);
    (h <= 23 && m <= 59 && sec <= 59).then_some((h, m, sec))
}
fn parse_utc_offset(s: &str) -> Option<i64> {
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1, s.strip_prefix('+')?),
    };
    // `+HH`, `+HHMM`, or `+HH:MM` only (proof20:
    // colon-stripping accepted `+1:2:3` / `+::12`, and
    // right-padding turned `+1` into +10:00).
    let digits: String = match rest.split_once(':') {
        Some((h, m)) => {
            if h.len() != 2 || m.len() != 2 {
                return None;
            }
            format!("{h}{m}")
        }
        None if rest.len() == 2 => format!("{rest}00"),
        None if rest.len() == 4 => rest.to_string(),
        None => return None,
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m): (i64, i64) = (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
    (h <= 23 && m <= 59).then_some(sign * (h * 3600 + m * 60))
}
pub fn parse_iso8601_epoch(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = match s.find(['T', 't', ' ']) {
        Some(i) => (&s[..i], s[i + 1..].trim_start()),
        None => (s, ""),
    };
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3 || date.len() > 10 {
        return None;
    }
    let (year, month, day): (i64, u32, u32) = (
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    );
    if rest.is_empty() {
        return epoch_utc(year, month, day, 0, 0, 0);
    }
    let (time, offset) = if let Some(t) = rest.strip_suffix(['Z', 'z']) {
        (t, 0)
    } else if let Some(i) = rest
        .as_bytes()
        .iter()
        .skip(1)
        .position(|b| *b == b'+' || *b == b'-')
        .map(|i| i + 1)
    {
        (&rest[..i], parse_utc_offset(&rest[i..])?)
    } else {
        (rest, 0)
    };
    let (h, m, sec) = parse_hms(time.trim())?;
    epoch_utc(year, month, day, h, m, sec)?.checked_sub(offset)
}
// BibTeX. Type/field names lowercased, key case preserved, values
// macro-expanded with grouping braces stripped and whitespace collapsed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BibEntry {
    pub entry_type: String,
    pub key: String,
    pub fields: Pairs,
}
impl BibEntry {
    pub fn get(&self, field: &str) -> Option<&str> {
        // Proof19: forged entries could carry unbounded
        // field lists; every get() was an unbounded scan
        // and validate/dedupe call it repeatedly.
        self.fields
            .iter()
            .take(MAX_FIELDS_PER_ENTRY)
            .find(|(n, _)| n.eq_ignore_ascii_case(field))
            .map(|(_, v)| v.as_str())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BibDatabase {
    pub entries: Vec<BibEntry>,
    pub diagnostics: Diags,
}
struct BibParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    macros: Pairs,
    errors: Diags,
}
impl<'a> BibParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn error(&mut self, offset: usize, message: impl Into<String>) {
        if self.errors.len() < MAX_BIB_ENTRIES {
            self.errors.push(err(offset, message));
        }
    }
    fn take_while(&mut self, pred: impl Fn(u8) -> bool) {
        self.pos += self.bytes[self.pos..]
            .iter()
            .take_while(|&&b| pred(b))
            .count();
    }
    fn skip_ws(&mut self) {
        self.take_while(|b| b.is_ascii_whitespace());
    }
    fn parse_name(&mut self) -> String {
        let start = self.pos;
        self.take_while(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        self.text[start..self.pos].to_ascii_lowercase()
    }
    fn parse_delimited(&mut self, quoted: bool, diagnose_truncation: bool) -> Option<String> {
        let start = self.pos;
        let mut depth = if quoted { 0usize } else { 1 };
        self.pos += 1;
        let content = self.pos;
        while let Some(b) = self.peek() {
            let closes =
                (quoted && b == b'"' && depth == 0) || (!quoted && b == b'}' && depth == 1);
            if closes {
                let raw = &self.text[content..self.pos];
                self.pos += 1;
                let out = raw
                    .replace("\\{", "\u{e000}")
                    .replace("\\}", "\u{e001}")
                    .replace(['{', '}'], "");
                let out = out
                    .replace("\\&", "&")
                    .replace("\\%", "%")
                    .replace("\\#", "#")
                    .replace("\\_", "_")
                    .replace("\\\\", "\\");
                let out = out.replace('\u{e000}', "{").replace('\u{e001}', "}");
                let collapsed = collapse_ws(&out);
                if diagnose_truncation && collapsed.len() > MAX_FIELD_VALUE_BYTES {
                    // Silent truncation is a false-ready
                    // subset (proof16).
                    self.error(start, "field value truncated at cap");
                }
                return Some(truncate_to(&collapsed, MAX_FIELD_VALUE_BYTES).to_string());
            }
            match b {
                b'\\' => self.pos = (self.pos + 2).min(self.bytes.len()),
                b'{' => {
                    depth = depth.saturating_add(1);
                    if depth > MAX_BRACE_DEPTH {
                        self.error(start, "brace depth cap");
                        return None;
                    }
                    self.pos += 1;
                }
                b'}' => {
                    depth = depth.saturating_sub(1);
                    self.pos += 1;
                }
                _ => self.pos += 1,
            }
        }
        let what = if quoted { "quoted" } else { "braced" };
        self.error(start, format!("unterminated {what} value"));
        None
    }
    fn parse_value(&mut self) -> Option<String> {
        let mut out = String::new();
        let mut truncated = false;
        loop {
            self.skip_ws();
            // Borrow macro expansions instead of cloning
            // them (proof16 candidate: a 16 KiB macro
            // referenced per `#` segment was cloned in full
            // before the cap check decided to drop it —
            // gigabytes of copying for a capped value).
            // Only the prefix that fits the remaining cap
            // is appended.
            let part: std::borrow::Cow<'_, str> = match self.peek()? {
                b'{' => std::borrow::Cow::Owned(self.parse_delimited(false, true)?),
                b'"' => std::borrow::Cow::Owned(self.parse_delimited(true, true)?),
                _ => {
                    let start = self.pos;
                    self.take_while(|b| b.is_ascii_alphanumeric() || b"_-.:/+".contains(&b));
                    if self.pos == start {
                        self.error(start, "expected a value");
                        return None;
                    }
                    let token = &self.text[start..self.pos];
                    if token.parse::<i64>().is_ok() {
                        std::borrow::Cow::Owned(token.to_string())
                    } else if let Some((_, expanded)) = self
                        .macros
                        .iter()
                        .rev()
                        .find(|(n, _)| n.eq_ignore_ascii_case(token))
                    {
                        std::borrow::Cow::Borrowed(expanded.as_str())
                    } else {
                        self.error(start, format!("undefined macro '{token}'"));
                        std::borrow::Cow::Owned(token.to_string())
                    }
                }
            };
            if !part.is_empty() {
                let separator = usize::from(!out.is_empty());
                let remaining = MAX_FIELD_VALUE_BYTES.saturating_sub(out.len() + separator);
                if remaining == 0 {
                    truncated = true;
                } else {
                    if separator == 1 {
                        out.push(' ');
                    }
                    let take = truncate_to(&part, remaining);
                    if take.len() < part.len() {
                        truncated = true;
                    }
                    out.push_str(take);
                }
            }
            drop(part);
            self.skip_ws();
            if self.peek() != Some(b'#') {
                break;
            }
            self.pos += 1;
        }
        if truncated {
            self.error(self.pos, "field value truncated at cap");
        }
        Some(truncate_to(&collapse_ws(&out), MAX_FIELD_VALUE_BYTES).to_string())
    }
    fn recover(&mut self) {
        if self.pos > 0 && self.bytes[self.pos - 1] != b'\n' {
            self.pos = self.text[self.pos..]
                .find("\n@")
                .map_or(self.bytes.len(), |i| self.pos + i + 1);
        }
    }
}
pub fn parse_bibtex(input: &str) -> Result<BibDatabase, Leap22Error> {
    check_input(input)?;
    let mut p = BibParser {
        text: input,
        bytes: input.as_bytes(),
        pos: 0,
        macros: vec![],
        errors: vec![],
    };
    let (mut entries, mut seen_keys) = (Vec::new(), HashSet::new());
    while p.pos < p.bytes.len() {
        match p.bytes[p.pos..].iter().position(|&b| b == b'@') {
            Some(rel) => p.pos += rel + 1,
            None => break,
        }
        let at = p.pos - 1;
        p.skip_ws();
        let entry_type = p.parse_name();
        p.skip_ws();
        if entry_type.is_empty() || p.peek() != Some(b'{') {
            p.error(at, format!("bad @{entry_type}"));
            p.recover();
            continue;
        }
        if entry_type == "comment" || entry_type == "preamble" {
            let _ = p.parse_delimited(false, false);
            continue;
        }
        if entry_type == "string" {
            p.pos += 1;
            p.skip_ws();
            let name = p.parse_name();
            p.skip_ws();
            if name.is_empty() || p.peek() != Some(b'=') {
                p.error(at, "bad @string");
                p.recover();
                continue;
            }
            p.pos += 1;
            match p.parse_value() {
                Some(value) if p.macros.len() < MAX_MACROS => p.macros.push((name, value)),
                Some(_) => p.error(at, "macro cap: @string dropped"),
                None => {
                    p.recover();
                    continue;
                }
            }
            p.skip_ws();
            if p.peek() == Some(b'}') {
                p.pos += 1;
            } else {
                p.recover();
            }
            continue;
        }
        if entries.len() >= MAX_BIB_ENTRIES {
            p.error(at, "entry cap");
            break;
        }
        p.pos += 1;
        p.skip_ws();
        let key_start = p.pos;
        p.take_while(|b| b != b',' && b != b'}' && !b.is_ascii_whitespace());
        let key = p.text[key_start..p.pos].trim().to_string();
        if key.is_empty() {
            p.error(at, format!("empty key in @{entry_type}"));
        } else if !seen_keys.insert(key.to_ascii_lowercase()) {
            p.error(at, format!("duplicate key '{key}'"));
        }
        let mut entry = BibEntry {
            entry_type,
            key,
            fields: Vec::new(),
        };
        let mut closed = false;
        loop {
            p.skip_ws();
            match p.peek() {
                Some(b'}') => {
                    p.pos += 1;
                    closed = true;
                    break;
                }
                Some(b',') => {
                    p.pos += 1;
                    continue;
                }
                None => break,
                _ => {}
            }
            let field_at = p.pos;
            let field = p.parse_name();
            p.skip_ws();
            if field.is_empty() || p.peek() != Some(b'=') {
                p.error(field_at, format!("malformed field '{field}'"));
                break;
            }
            p.pos += 1;
            let Some(value) = p.parse_value() else { break };
            if entry.fields.iter().any(|(n, _)| *n == field) {
                p.error(field_at, format!("duplicate field '{field}'"));
            } else if entry.fields.len() < MAX_FIELDS_PER_ENTRY {
                entry.fields.push((field, value));
            } else {
                p.error(field_at, format!("field cap: '{field}' dropped"));
            }
        }
        entries.push(entry);
        if !closed {
            p.error(at, "unclosed entry");
            p.recover();
            if p.peek() == Some(b'@') && p.pos <= at {
                p.pos = at + 1;
            }
        }
    }
    Ok(BibDatabase {
        entries,
        diagnostics: p.errors,
    })
}
pub fn resolve_crossrefs(db: &mut BibDatabase) -> Diags {
    // Proof19: each entry re-walked its whole crossref
    // chain (lowercasing + hashing the target and
    // re-scanning fields at every step), so a forged
    // 6,000-entry chain was quadratic with allocations
    // throughout. The crossref graph is functional (one
    // outgoing edge per entry), so resolve it with
    // memoised DP instead: each entry's inherited-field
    // list is computed once from its parent's, shared by
    // `Rc`, and capped at twice the per-entry field cap
    // (enough that filtering out the entry's own names
    // can still fill it to the cap, exactly as the
    // chain-walking version did). Inherited names/values
    // are truncated to the parser's field caps; a forged
    // entry list longer than the parser's entry cap is
    // still resolved in full, in linear time.
    use std::rc::Rc;
    // (lowercased name, name as written, value)
    type Field = Rc<(String, String, String)>;
    const MAX_INHERITED: usize = 2 * MAX_FIELDS_PER_ENTRY;
    // Diagnostics were one duplicate per entry reaching a
    // broken link, unbounded for a forged chain; cap them
    // like the parser's other diagnostic lists.
    const MAX_CROSSREF_ERRORS: usize = 256;
    let n = db.entries.len();
    let index: HashMap<String, usize> = db
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.key.to_ascii_lowercase(), i))
        .collect();
    // next[i]: resolved crossref target, or the diagnostic
    // for i's own broken link.
    let next: Vec<Option<Result<usize, String>>> = db
        .entries
        .iter()
        .map(|e| {
            e.get("crossref").map(|target| {
                index
                    .get(&target.to_ascii_lowercase())
                    .copied()
                    .ok_or_else(|| format!("unknown crossref '{}'", truncate_to(target, 128)))
            })
        })
        .collect();
    // Own inheritable fields, built only for entries some
    // other entry actually references.
    let mut targeted = vec![false; n];
    for link in &next {
        if let Some(Ok(parent)) = link {
            targeted[*parent] = true;
        }
    }
    let own_fields: Vec<Vec<Field>> = db
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            if !targeted[i] {
                return Vec::new();
            }
            e.fields
                .iter()
                .take(MAX_FIELDS_PER_ENTRY)
                .filter(|(name, _)| !name.eq_ignore_ascii_case("crossref"))
                .map(|(name, value)| {
                    let name = truncate_to(name, 256);
                    Rc::new((
                        name.to_ascii_lowercase(),
                        name.to_string(),
                        truncate_to(value, MAX_FIELD_VALUE_BYTES).to_string(),
                    ))
                })
                .collect()
        })
        .collect();
    // Merge `head` fields (nearest ancestor) in front of
    // the already-resolved `tail` list, first occurrence
    // of each name wins, capped at MAX_INHERITED.
    fn merge(head: &[Field], tail: &Rc<Vec<Field>>) -> Rc<Vec<Field>> {
        if head.is_empty() {
            return Rc::clone(tail);
        }
        let mut seen: HashSet<&str> = HashSet::with_capacity(head.len() + tail.len());
        let mut out: Vec<Field> = Vec::with_capacity((head.len() + tail.len()).min(MAX_INHERITED));
        for field in head.iter().chain(tail.iter()) {
            if out.len() >= MAX_INHERITED {
                break;
            }
            if seen.insert(field.0.as_str()) {
                out.push(Rc::clone(field));
            }
        }
        Rc::new(out)
    }
    #[derive(Clone)]
    enum Status {
        Ok,
        Unknown(String),
        // Node whose key the chain-walking version named
        // as the repeated node.
        Cycle(usize),
    }
    let empty: Rc<Vec<Field>> = Rc::new(Vec::new());
    let mut inherited: Vec<Option<Rc<Vec<Field>>>> = vec![None; n];
    let mut status: Vec<Option<Status>> = vec![None; n];
    // Position of a node in the current DFS path, if any.
    let mut path_pos: Vec<Option<usize>> = vec![None; n];
    // Work budget for the per-cycle-node rotation merges
    // below (the one place DP cannot share): a huge cycle
    // whose fields never fill the inherited cap would
    // otherwise be quadratic in the cycle length. Past
    // the budget, cycle inheritance is partial rather
    // than unbounded; the cycle diagnostic still reports.
    let mut cycle_budget = 4_000_000usize;
    for start in 0..n {
        if inherited[start].is_some() {
            continue;
        }
        let mut path: Vec<usize> = Vec::new();
        let mut cur = start;
        // Terminal state for the unwind: the inherited
        // list/status the last path node's parent implies.
        let (mut acc, acc_status, unwind_from) = loop {
            if let Some(done) = &inherited[cur] {
                // Parent already resolved.
                let acc = merge(&own_fields[cur], done);
                let st = status[cur].clone().unwrap_or(Status::Ok);
                break (acc, st, path.len());
            }
            if let Some(pos) = path_pos[cur] {
                // Cycle: path[pos..] in edge order. Each
                // cycle node's inherited list is the other
                // cycle nodes' fields in rotation order
                // (its own fields excluded, as the visited
                // set excluded them when walking).
                let cycle = &path[pos..];
                for (offset, &node) in cycle.iter().enumerate() {
                    let mut seen: HashSet<String> = HashSet::new();
                    let mut out: Vec<Field> = Vec::new();
                    'rotation: for step in 1..cycle.len() {
                        let ancestor = cycle[(offset + step) % cycle.len()];
                        for field in &own_fields[ancestor] {
                            if out.len() >= MAX_INHERITED {
                                break 'rotation;
                            }
                            if cycle_budget == 0 {
                                break 'rotation;
                            }
                            cycle_budget -= 1;
                            if seen.insert(field.0.clone()) {
                                out.push(Rc::clone(field));
                            }
                        }
                    }
                    inherited[node] = Some(Rc::new(out));
                    status[node] = Some(Status::Cycle(node));
                }
                // Nodes before the cycle inherit the whole
                // cycle starting at its entry node, and
                // report that entry as the repeated node.
                let entry = path[pos];
                let acc = merge(
                    &own_fields[entry],
                    inherited[entry].as_ref().unwrap_or(&empty),
                );
                break (acc, Status::Cycle(entry), pos);
            }
            path_pos[cur] = Some(path.len());
            path.push(cur);
            match &next[cur] {
                Some(Ok(parent)) => cur = *parent,
                Some(Err(msg)) => {
                    // Broken link: this node inherits
                    // nothing; earlier path nodes inherit
                    // through it and report the same error.
                    break (Rc::clone(&empty), Status::Unknown(msg.clone()), path.len());
                }
                None => break (Rc::clone(&empty), Status::Ok, path.len()),
            }
        };
        for &node in path[..unwind_from].iter().rev() {
            inherited[node] = Some(Rc::clone(&acc));
            status[node] = Some(acc_status.clone());
            acc = merge(&own_fields[node], &acc);
        }
        for &node in &path {
            path_pos[node] = None;
        }
    }
    let mut errors = Vec::new();
    for i in 0..n {
        if errors.len() >= MAX_CROSSREF_ERRORS {
            break;
        }
        match &status[i] {
            Some(Status::Unknown(msg)) => errors.push(err(0, msg.clone())),
            Some(Status::Cycle(node)) => {
                let key = truncate_to(&db.entries[*node].key, 1024);
                errors.push(err(0, format!("crossref cycle at '{key}'")));
            }
            _ => {}
        }
    }
    for i in 0..n {
        if db.entries[i].fields.len() >= MAX_FIELDS_PER_ENTRY {
            continue;
        }
        let Some(fields) = &inherited[i] else {
            continue;
        };
        if fields.is_empty() {
            continue;
        }
        let mut present: HashSet<String> = db.entries[i]
            .fields
            .iter()
            .take(MAX_FIELDS_PER_ENTRY)
            .map(|(name, _)| truncate_to(name, 256).to_ascii_lowercase())
            .collect();
        for field in fields.iter() {
            if db.entries[i].fields.len() >= MAX_FIELDS_PER_ENTRY {
                break;
            }
            if present.insert(field.0.clone()) {
                db.entries[i]
                    .fields
                    .push((field.1.clone(), field.2.clone()));
            }
        }
    }
    errors
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Author {
    pub first: String,
    pub last: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorList {
    pub authors: Vec<Author>,
    pub et_al: bool,
}
pub fn parse_authors(field: &str) -> AuthorList {
    let field = truncate_to(field, MAX_FIELD_VALUE_BYTES);
    let normalised = field.replace(" AND ", " and ");
    let mut list = AuthorList::default();
    for part in normalised.split(" and ") {
        let part = part.trim();
        if part.eq_ignore_ascii_case("others") {
            list.et_al = true;
            continue;
        }
        if part.is_empty() || list.authors.len() >= MAX_AUTHORS {
            continue;
        }
        // Char-array replace scans char by char even when
        // no braces exist (the common case, and the proof19
        // sort_entries hot spot on long author fields);
        // probe first with memchr-backed contains.
        let collapsed = collapse_ws(part);
        let name = if collapsed.contains('{') || collapsed.contains('}') {
            collapsed.replace(['{', '}'], "")
        } else {
            collapsed
        };
        let author = if let Some((last, rest)) = name.split_once(',') {
            let first = rest.rsplit(',').next().unwrap_or(rest).trim();
            Author {
                first: first.into(),
                last: last.trim().into(),
            }
        } else {
            let tokens: Vec<&str> = name.split_whitespace().collect();
            match tokens.len() {
                0 | 1 => Author {
                    first: String::new(),
                    last: tokens.first().copied().unwrap_or("").into(),
                },
                n => Author {
                    first: tokens[..n - 1].join(" "),
                    last: tokens[n - 1].into(),
                },
            }
        };
        list.authors.push(author);
    }
    list
}
pub fn normalize_doi(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    let mut s = s
        .strip_prefix("https://doi.org/")
        .or_else(|| s.strip_prefix("doi:"))
        .unwrap_or(&s)
        .trim_start()
        .to_string();
    while s.ends_with(['.', ',', ';']) {
        s.pop();
    }
    let valid = s.split_once('/').map_or(false, |(reg, suffix)| {
        !suffix.is_empty()
            && !suffix.chars().any(char::is_whitespace)
            && reg.strip_prefix("10.").map_or(false, |r| {
                !r.is_empty()
                    && r.split('.')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            })
    });
    valid.then_some(s)
}
pub fn entry_year(entry: &BibEntry) -> Option<i32> {
    entry
        .get("year")?
        .split(|c: char| !c.is_ascii_digit())
        .find(|t| t.len() == 4)?
        .parse::<i32>()
        .ok()
        .filter(|y| (1000..=2999).contains(y))
}
pub fn validate_entry(entry: &BibEntry) -> Diags {
    // Proof19: the parser lowercases types, but a forged
    // `Article` silently required nothing (false-ready).
    let ty = entry.entry_type.as_str();
    let required: &[&str] = if ty.eq_ignore_ascii_case("article") {
        &["author", "title", "journal", "year"]
    } else if ty.eq_ignore_ascii_case("book") {
        &["title", "publisher", "year"]
    } else if ty.eq_ignore_ascii_case("inproceedings")
        || ty.eq_ignore_ascii_case("conference")
        || ty.eq_ignore_ascii_case("incollection")
    {
        &["author", "title", "booktitle", "year"]
    } else if ty.eq_ignore_ascii_case("phdthesis") || ty.eq_ignore_ascii_case("mastersthesis") {
        &["author", "title", "school", "year"]
    } else if ty.eq_ignore_ascii_case("techreport") {
        &["author", "title", "institution", "year"]
    } else {
        &[]
    };
    let errors: Diags = required
        .iter()
        .filter(|f| entry.get(f).map_or(true, |v| v.trim().is_empty()))
        .map(|f| err(0, format!("'{}' missing '{f}'", entry.key)))
        .collect();
    errors
}
pub fn find_duplicates(entries: &[BibEntry]) -> Vec<(usize, usize)> {
    fn norm_title(title: &str) -> String {
        let cleaned: String = title
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { ' ' })
            .collect();
        collapse_ws(&cleaned.to_lowercase())
    }
    let (mut out, mut by_doi, mut by_title) = (Vec::new(), HashMap::new(), HashMap::new());
    for (i, entry) in entries.iter().enumerate().take(MAX_BIB_ENTRIES) {
        if let Some(doi) = entry.get("doi").and_then(normalize_doi) {
            if let Some(first) = by_doi.insert(doi.clone(), i) {
                out.push((first, i));
            }
        }
        if let (Some(title), Some(year)) = (entry.get("title"), entry_year(entry)) {
            let key = (norm_title(title), year);
            if !key.0.is_empty() {
                if let Some(first) = by_title.insert(key, i) {
                    if !out.contains(&(first, i)) {
                        out.push((first, i));
                    }
                }
            }
        }
    }
    out
}
pub fn sort_entries(entries: &mut [BibEntry]) {
    fn surname(e: &BibEntry) -> String {
        let field = e.get("author").or_else(|| e.get("editor")).unwrap_or("");
        parse_authors(field)
            .authors
            .first()
            .map_or(String::new(), |a| a.last.to_ascii_lowercase())
    }
    // Proof19: surname() re-ran parse_authors on both
    // sides of every comparison (O(n log n) parses).
    entries.sort_by_cached_key(|e| {
        (
            surname(e),
            entry_year(e).unwrap_or(i32::MAX),
            e.key.to_ascii_lowercase(),
        )
    });
}
pub fn serialize_bibtex(entries: &[BibEntry]) -> String {
    // Forged type/key/field names were interpolated raw
    // (proof16: a key containing `}` + newline injected a
    // whole second entry on reparse), and the output cap
    // truncated the finished string mid-entry into invalid
    // BibTeX. Validate names against the parser's grammar
    // (skipping what cannot be represented) and budget
    // each entry against the remaining output cap before
    // escaping, always closing entries properly.
    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }
    fn valid_key(key: &str) -> bool {
        !key.is_empty()
            && key.chars().all(|c| {
                !c.is_whitespace()
                    && !c.is_control()
                    && !matches!(c, '{' | '}' | ',' | '=' | '"' | '#' | '%' | '(' | ')')
            })
    }
    let mut out = String::new();
    for entry in entries.iter().take(MAX_BIB_ENTRIES) {
        if out.len() >= MAX_OUTPUT_BYTES {
            break;
        }
        if !valid_name(&entry.entry_type) || !valid_key(&entry.key) {
            continue;
        }
        let budget = MAX_OUTPUT_BYTES - out.len();
        let mut text = format!(
            "@{}{{{},\n",
            entry.entry_type.to_ascii_lowercase(),
            entry.key
        );
        if text.len() + 3 > budget {
            break;
        }
        for (name, value) in entry.fields.iter().take(MAX_FIELDS_PER_ENTRY) {
            if !valid_name(name) {
                continue;
            }
            // Reserve room for the closing "}\n\n".
            let remaining = budget.saturating_sub(text.len() + 3);
            let overhead = name.len() + 8; // "  name = {},\n"
            if remaining <= overhead {
                break;
            }
            // Escaping at most doubles a value; truncate
            // before escaping so a forged huge value is
            // never fully copied for a capped output.
            let value = truncate_to(
                value,
                ((remaining - overhead) / 2).min(MAX_FIELD_VALUE_BYTES),
            );
            let escaped = value.replace(['\n', '\r', '\t'], " ");
            let escaped = escaped
                .replace('\\', "\\\\")
                .replace('{', "\\{")
                .replace('}', "\\}")
                .replace('&', "\\&");
            text.push_str(&format!(
                "  {} = {{{escaped}}},\n",
                name.to_ascii_lowercase()
            ));
        }
        text.push_str("}\n\n");
        out.push_str(&text);
    }
    out
}
pub fn cite_author_year(entry: &BibEntry, narrative: bool) -> String {
    let field = entry
        .get("author")
        .or_else(|| entry.get("editor"))
        .unwrap_or("");
    let list = parse_authors(field);
    let names: Vec<&str> = list
        .authors
        .iter()
        .map(|a| a.last.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    // Proof19: a forged megabyte key/surname was cloned
    // whole into the citation; cap the rendered name.
    let cap_name = |n: &str| truncate_to(n, 256).to_string();
    let who = match names.len() {
        0 => cap_name(&entry.key),
        1 if list.et_al => format!("{} et al.", cap_name(names[0])),
        1 => cap_name(names[0]),
        2 if !list.et_al => format!("{} & {}", cap_name(names[0]), cap_name(names[1])),
        _ => format!("{} et al.", cap_name(names[0])),
    };
    let year = entry_year(entry).map_or("n.d.".into(), |y| y.to_string());
    if narrative {
        format!("{who} ({year})")
    } else {
        format!("({who}, {year})")
    }
}
// Logs. Severity ordered Unknown < Trace < … < Fatal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LogLevel {
    #[default]
    Unknown,
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}
impl LogLevel {
    pub fn is_error(self) -> bool {
        self >= LogLevel::Error
    }
}
pub fn parse_level(word: &str) -> LogLevel {
    let w = word
        .trim()
        .trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ':' | ','));
    match w.to_ascii_lowercase().as_str() {
        "trace" => LogLevel::Trace,
        "debug" => LogLevel::Debug,
        "info" | "notice" => LogLevel::Info,
        "warn" | "warning" => LogLevel::Warn,
        "error" | "err" | "severe" => LogLevel::Error,
        "fatal" | "crit" | "critical" | "alert" | "emerg" | "panic" => LogLevel::Fatal,
        _ => LogLevel::Unknown,
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogRecord {
    pub timestamp_raw: String,
    pub epoch_seconds: Option<i64>,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
    pub fields: Pairs,
}
impl LogRecord {
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .take(MAX_LOG_FIELDS)
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogParseOutcome {
    pub records: Vec<LogRecord>,
    pub diagnostics: Diags,
}
fn push_field(fields: &mut Pairs, name: &str, value: impl Into<String>) {
    if fields.len() < MAX_LOG_FIELDS && !name.is_empty() {
        let value = value.into();
        fields.push((
            truncate_to(name, 128).into(),
            truncate_to(&value, MAX_FIELD_VALUE_BYTES).into(),
        ));
    }
}
fn split_token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim_start()),
        None => (s, ""),
    }
}
fn scan_quoted(line: &str, i: &mut usize) -> Option<String> {
    // Single-pass escape decoding (proof20: ordered
    // replace() decoded `\\n` into backslash+newline and
    // never decoded \uXXXX; invalid escapes passed through
    // as data). JSON escape set; anything else refuses.
    let bytes = line.as_bytes();
    if bytes.get(*i) != Some(&b'"') {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    let push = |out: &mut String, c: char| {
        if out.len() < MAX_FIELD_VALUE_BYTES {
            out.push(c);
        }
    };
    while *i < bytes.len() {
        match bytes[*i] {
            b'"' => {
                *i += 1;
                return Some(truncate_to(&out, MAX_FIELD_VALUE_BYTES).into());
            }
            b'\\' => {
                let esc = *bytes.get(*i + 1)?;
                *i += 2;
                match esc {
                    b'n' => push(&mut out, '\n'),
                    b't' => push(&mut out, '\t'),
                    b'r' => push(&mut out, '\r'),
                    b'b' => push(&mut out, '\u{0008}'),
                    b'f' => push(&mut out, '\u{000c}'),
                    b'"' => push(&mut out, '"'),
                    b'\\' => push(&mut out, '\\'),
                    b'/' => push(&mut out, '/'),
                    b'u' => {
                        let hex = |at: usize| -> Option<u32> {
                            let text = line.get(at..at + 4)?;
                            if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return None;
                            }
                            u32::from_str_radix(text, 16).ok()
                        };
                        let mut unit = hex(*i)?;
                        *i += 4;
                        if (0xd800..0xdc00).contains(&unit) {
                            // High surrogate: a low one must follow.
                            if bytes.get(*i) != Some(&b'\\') || bytes.get(*i + 1) != Some(&b'u') {
                                return None;
                            }
                            let low = hex(*i + 2)?;
                            if !(0xdc00..0xe000).contains(&low) {
                                return None;
                            }
                            *i += 6;
                            unit = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                        } else if (0xdc00..0xe000).contains(&unit) {
                            return None;
                        }
                        push(&mut out, char::from_u32(unit)?);
                    }
                    _ => return None,
                }
            }
            _ => {
                let c = line[*i..].chars().next()?;
                push(&mut out, c);
                *i += c.len_utf8();
            }
        }
    }
    None
}
fn parse_rfc5424(line: &str, diags: &mut Diags, offset: usize) -> Option<LogRecord> {
    let rest = line.strip_prefix('<')?;
    let close = rest.find('>')?;
    if close > 3 {
        return None;
    }
    let pri: u32 = rest[..close].parse().ok()?;
    let mut tokens = rest[close + 1..].splitn(7, ' ');
    let version = tokens.next()?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (timestamp, _host, app) = (tokens.next()?, tokens.next()?, tokens.next()?);
    let (_pid, _msgid) = (tokens.next().unwrap_or("-"), tokens.next().unwrap_or("-"));
    let mut rest = tokens.next().unwrap_or("");
    rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix("- ") {
        rest = after;
    } else if rest == "-" {
        rest = "";
    } else if rest.starts_with('[') {
        while rest.starts_with('[') {
            // skip structured-data elements
            rest = rest[rest.find(']')? + 1..].trim_start();
        }
    }
    let mut record = LogRecord::default();
    if pri > 191 {
        diags.push(err(offset, format!("PRI {pri} out of range")));
    } else {
        record.level = match pri % 8 {
            0..=2 => LogLevel::Fatal,
            3 => LogLevel::Error,
            4 => LogLevel::Warn,
            5 | 6 => LogLevel::Info,
            _ => LogLevel::Debug,
        };
    }
    if timestamp != "-" {
        record.timestamp_raw = timestamp.into();
        record.epoch_seconds = parse_iso8601_epoch(timestamp);
    }
    if app != "-" {
        record.source = app.into();
    }
    record.message = rest.trim_start().trim_start_matches('\u{feff}').into();
    Some(record)
}
fn parse_syslog_bsd(line: &str, default_year: i32) -> Option<LogRecord> {
    let (month_name, rest) = split_token(line);
    if month_name.len() != 3 {
        return None;
    }
    let month = month_from_name(month_name)?;
    let (day_raw, rest) = split_token(rest);
    let day: u32 = day_raw.parse().ok()?;
    let (time_raw, rest) = split_token(rest);
    let (h, m, s) = parse_hms(time_raw)?;
    let (host, rest) = split_token(rest);
    let colon = rest.find(": ")?;
    let tag = &rest[..colon];
    if host.is_empty() || tag.is_empty() || tag.len() > 128 || tag.contains(char::is_whitespace) {
        return None;
    }
    let (app, pid) = match tag.split_once('[') {
        Some((app, pid)) => (app, pid.trim_end_matches(']')),
        None => (tag, ""),
    };
    let raw_message = rest[colon + 2..].trim();
    let (token, after) = split_token(raw_message);
    let mut record = LogRecord::default();
    record.timestamp_raw = format!("{month_name} {day_raw} {time_raw}");
    record.epoch_seconds = epoch_utc(default_year as i64, month, day, h, m, s);
    record.level = parse_level(token);
    record.source = app.into();
    record.message = if record.level != LogLevel::Unknown && !after.is_empty() {
        after.trim_start_matches([':', '-', ' ']).into()
    } else {
        raw_message.into()
    };
    if !pid.is_empty() {
        push_field(&mut record.fields, "pid", pid);
    }
    Some(record)
}
fn parse_apache(line: &str) -> Option<LogRecord> {
    let parts: Vec<&str> = line.split('"').collect();
    if parts.len() < 3 {
        return None;
    }
    let bracket = parts[0].find(" [")?;
    let mut head = parts[0][..bracket].split_whitespace();
    let host = head.next()?;
    if head.count() < 2 {
        return None;
    }
    let date_raw = parts[0][bracket + 2..].trim_end().strip_suffix(']')?.trim();
    let mut req = parts[1].split_whitespace();
    let (method, path) = (req.next().unwrap_or(""), req.next().unwrap_or(""));
    let (status_raw, _) = split_token(parts[2].trim_start());
    let status: u32 = status_raw.parse().ok()?;
    let epoch = (|| {
        let (date_part, offset_part) = date_raw.rsplit_once(' ')?;
        let (dmy, time) = date_part.split_once(':')?;
        let mut d = dmy.split('/');
        let (day, month, year): (u32, u32, i64) = (
            d.next()?.parse().ok()?,
            month_from_name(d.next()?)?,
            d.next()?.parse().ok()?,
        );
        let (h, m, s) = parse_hms(time)?;
        epoch_utc(year, month, day, h, m, s)?.checked_sub(parse_utc_offset(offset_part)?)
    })();
    let mut record = LogRecord::default();
    record.timestamp_raw = date_raw.into();
    record.epoch_seconds = epoch;
    record.level = match status {
        500.. => LogLevel::Error,
        400.. => LogLevel::Warn,
        _ => LogLevel::Info,
    };
    record.source = host.into();
    record.message = format!("{method} {path} {status}").trim().into();
    Some(record)
}
fn record_from_pairs(pairs: Pairs) -> LogRecord {
    let mut record = LogRecord::default();
    for (name, value) in pairs {
        match name.to_ascii_lowercase().as_str() {
            "level" | "lvl" | "severity" => {
                record.level = match value.parse::<i64>() {
                    Ok(60..) => LogLevel::Fatal,
                    Ok(50..) => LogLevel::Error,
                    Ok(40..) => LogLevel::Warn,
                    Ok(30..) => LogLevel::Info,
                    Ok(20..) => LogLevel::Debug,
                    Ok(_) => LogLevel::Trace,
                    Err(_) => parse_level(&value),
                };
            }
            "msg" | "message" => record.message = value,
            "time" | "ts" | "timestamp" => {
                record.epoch_seconds = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .or_else(|| parse_iso8601_epoch(&value));
                record.timestamp_raw = value;
            }
            "logger" | "source" | "app" | "host" if record.source.is_empty() => {
                record.source = value
            }
            _ => push_field(&mut record.fields, &name, value),
        }
    }
    record
}
fn parse_logfmt(line: &str) -> Option<(LogRecord, bool)> {
    let bytes = line.as_bytes();
    let (mut pairs, mut i): (Pairs, usize) = (Vec::new(), 0);
    while i < bytes.len() && pairs.len() < MAX_LOG_FIELDS {
        i += bytes[i..]
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        i += bytes[i..]
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
            .count();
        if i == key_start || i >= bytes.len() || bytes[i] != b'=' {
            return None;
        }
        let key = &line[key_start..i];
        i += 1;
        let value = if i < bytes.len() && bytes[i] == b'"' {
            scan_quoted(line, &mut i)?
        } else {
            let start = i;
            i += bytes[i..]
                .iter()
                .take_while(|b| !b.is_ascii_whitespace())
                .count();
            line[start..i].into()
        };
        pairs.push((key.into(), value));
    }
    // Field-cap subset is diagnosed by the caller
    // (proof16: level/msg past the cap vanished silently).
    let truncated = pairs.len() >= MAX_LOG_FIELDS && line[i..].chars().any(|c| !c.is_whitespace());
    (pairs.len() >= 2).then(|| (record_from_pairs(pairs), truncated))
}

/// Validate one nested JSON value in place, advancing `i`
/// past it (proof24: nested values were skipped with
/// bracket matching only, so `{"n":01}`, `{"n" 1}` and
/// `[1,,2]` presented as a clean structured record).
/// Bounded recursion via MAX_BRACE_DEPTH; any grammar
/// violation returns false and the caller rejects the
/// whole line to the generic fallback.
fn validate_nested_json(line: &str, i: &mut usize, depth: usize) -> bool {
    let bytes = line.as_bytes();
    fn skip_ws(bytes: &[u8], i: &mut usize) {
        *i += bytes[*i..]
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
    }
    skip_ws(bytes, i);
    match bytes.get(*i) {
        Some(b'"') => {
            // Reject unescaped control chars, which
            // scan_quoted alone would pass through.
            let mut j = *i + 1;
            loop {
                match bytes.get(j) {
                    None => return false,
                    Some(b'\\') => j += 2,
                    Some(b'"') => break,
                    Some(&b) if b < 0x20 => return false,
                    Some(_) => j += 1,
                }
            }
            scan_quoted(line, i).is_some()
        }
        Some(b'{') => {
            if depth > MAX_BRACE_DEPTH {
                return false;
            }
            *i += 1;
            skip_ws(bytes, i);
            if bytes.get(*i) == Some(&b'}') {
                *i += 1;
                return true;
            }
            loop {
                skip_ws(bytes, i);
                if bytes.get(*i) != Some(&b'"') || !validate_nested_json(line, i, depth + 1) {
                    return false;
                }
                skip_ws(bytes, i);
                if bytes.get(*i) != Some(&b':') {
                    return false;
                }
                *i += 1;
                if !validate_nested_json(line, i, depth + 1) {
                    return false;
                }
                skip_ws(bytes, i);
                match bytes.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b'}') => {
                        *i += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        Some(b'[') => {
            if depth > MAX_BRACE_DEPTH {
                return false;
            }
            *i += 1;
            skip_ws(bytes, i);
            if bytes.get(*i) == Some(&b']') {
                *i += 1;
                return true;
            }
            loop {
                if !validate_nested_json(line, i, depth + 1) {
                    return false;
                }
                skip_ws(bytes, i);
                match bytes.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b']') => {
                        *i += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        Some(_) => {
            let start = *i;
            *i += bytes[*i..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
                .count();
            let scalar = &line[start..*i];
            matches!(scalar, "true" | "false" | "null") || crate::leap17::valid_json_number(scalar)
        }
        None => false,
    }
}
fn parse_json_line(line: &str) -> Option<(LogRecord, bool)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        *i += bytes[*i..]
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
    };
    skip_ws(&mut i);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut pairs: Pairs = Vec::new();
    let mut truncated = false;
    let mut after_comma = false;
    loop {
        skip_ws(&mut i);
        match bytes.get(i) {
            // Trailing comma (proof20) is not JSON.
            Some(b'}') if !after_comma => break,
            Some(b'"') => {}
            _ => return None,
        }
        if pairs.len() >= MAX_LOG_FIELDS {
            truncated = true;
            break;
        }
        let key = scan_quoted(line, &mut i)?;
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_ws(&mut i);
        let value = match bytes.get(i) {
            Some(b'"') => scan_quoted(line, &mut i)?,
            Some(b'{') | Some(b'[') => {
                // Full nested grammar validation (proof24),
                // not bracket matching alone.
                if !validate_nested_json(line, &mut i, 1) {
                    return None;
                }
                "<nested>".into()
            }
            Some(_) => {
                let start = i;
                i += bytes[i..]
                    .iter()
                    .take_while(|&&b| b != b',' && b != b'}')
                    .count();
                let scalar = line[start..i].trim();
                // Scalars must be JSON scalars (proof23
                // batch 2: empty/`nul`/`01` values presented
                // as a clean structured record).
                if !matches!(scalar, "true" | "false" | "null")
                    && !crate::leap17::valid_json_number(scalar)
                {
                    return None;
                }
                scalar.into()
            }
            None => return None,
        };
        pairs.push((key, value));
        skip_ws(&mut i);
        match bytes.get(i) {
            Some(b',') => {
                i += 1;
                after_comma = true;
            }
            Some(b'}') => break,
            _ => return None,
        }
    }
    // The closing brace must end the line (proof20:
    // trailing garbage was silently dropped and the line
    // presented as a clean structured record). The
    // field-cap break above also lands here with `i`
    // mid-object; that subset is already diagnosed, so
    // only check when the object actually closed.
    if pairs.is_empty() {
        return None;
    }
    if !truncated {
        i += 1; // past '}'
        skip_ws(&mut i);
        if i != bytes.len() {
            return None;
        }
    }
    Some((record_from_pairs(pairs), truncated))
}
fn parse_generic(line: &str) -> LogRecord {
    let (mut rest, mut record) = (line.trim(), LogRecord::default());
    let (first, after_first) = split_token(rest);
    let first = first.trim_matches(|c| matches!(c, '[' | ']'));
    if first.len() >= 10 && first.as_bytes().get(4) == Some(&b'-') {
        let (second, after_second) = split_token(after_first);
        let combined = format!("{first} {second}");
        let (candidate, after) = if first.len() == 10 && parse_iso8601_epoch(&combined).is_some() {
            (combined.as_str(), after_second)
        } else {
            (first, after_first)
        };
        if let Some(epoch) = parse_iso8601_epoch(candidate) {
            record.timestamp_raw = candidate.into();
            record.epoch_seconds = Some(epoch);
            rest = after;
        }
    }
    let (token, after) = split_token(rest);
    let level = parse_level(token);
    if level != LogLevel::Unknown && !after.is_empty() {
        record.level = level;
        rest = after.trim_start_matches([':', '-', ' ']);
    }
    record.message = rest.trim().into();
    record
}
pub fn parse_log(input: &str, default_year: i32) -> Result<LogParseOutcome, Leap22Error> {
    check_input(input)?;
    let mut outcome = LogParseOutcome::default();
    let mut offset = 0usize;
    for (line_no, raw_line) in input.lines().enumerate() {
        let line_offset = offset;
        offset = offset.saturating_add(raw_line.len() + 1);
        if line_no >= MAX_LOG_LINES {
            outcome.diagnostics.push(err(line_offset, "log line cap"));
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line = if trimmed.len() > MAX_LOG_LINE_BYTES {
            outcome.diagnostics.push(err(line_offset, "line truncated"));
            truncate_to(trimmed, MAX_LOG_LINE_BYTES)
        } else {
            trimmed
        };
        let record = if line.starts_with('{') {
            match parse_json_line(line) {
                Some((record, truncated)) => {
                    if truncated {
                        outcome
                            .diagnostics
                            .push(err(line_offset, "log field cap: record is a subset"));
                    }
                    record
                }
                None => parse_generic(line),
            }
        } else if line.starts_with('<') {
            parse_rfc5424(line, &mut outcome.diagnostics, line_offset)
                .unwrap_or_else(|| parse_generic(line))
        } else {
            parse_apache(line)
                .or_else(|| parse_syslog_bsd(line, default_year))
                .or_else(|| match parse_logfmt(line) {
                    Some((record, truncated)) => {
                        if truncated {
                            outcome
                                .diagnostics
                                .push(err(line_offset, "log field cap: record is a subset"));
                        }
                        Some(record)
                    }
                    None => None,
                })
                .unwrap_or_else(|| parse_generic(line))
        };
        outcome.records.push(record);
    }
    Ok(outcome)
}
pub fn time_bucket_histogram(rs: &[LogRecord], bucket: i64) -> Vec<(i64, usize)> {
    if bucket <= 0 {
        return Vec::new();
    }
    let mut buckets: BTreeMap<i64, usize> = BTreeMap::new();
    for epoch in rs
        .iter()
        .take(MAX_LOG_LINES)
        .filter_map(|r| r.epoch_seconds)
    {
        let start = epoch.div_euclid(bucket).saturating_mul(bucket);
        *buckets.entry(start).or_insert(0) += 1;
        if buckets.len() > MAX_TIME_BUCKETS {
            break;
        }
    }
    buckets.into_iter().collect()
}
pub fn fingerprint_message(message: &str) -> String {
    fn map_token(token: &str) -> String {
        let core = token.trim_matches(|c| matches!(c, ',' | ';' | ':' | '(' | ')' | '[' | ']'));
        if core.is_empty() {
            return String::new();
        }
        if core.starts_with('/') && core.len() > 1 {
            return "<path>".into();
        }
        // Bare JWT/JWE (proof22-24): 2/3/5 base64url
        // segments. The header need not start `eyJ`, the
        // final segment may be short or empty, wrappers
        // include backtick/star/equals/hash, and dots may
        // be percent-encoded or fullwidth. Segment shape
        // (charset, lengths, mixed-case/digit presence)
        // keeps ordinary dotted words and hostnames out.
        let jwt_owned: String = core
            .chars()
            .map(|c| match c {
                '\u{ff0e}' | '\u{3002}' => '.',
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                _ => c,
            })
            .collect::<String>()
            .replace("%2E", ".")
            .replace("%2e", ".");
        let jwt = jwt_owned
            .trim_matches(|c| {
                matches!(
                    c,
                    '"' | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                        | '*'
                        | '#'
                        | '='
                        | '|'
                        | '!'
                        | '?'
                )
            })
            .trim_end_matches('.');
        if jwt.contains('.') {
            let segments: Vec<&str> = jwt.split('.').collect();
            let shape_ok = segments.iter().all(|s| {
                let body = s.trim_end_matches('=');
                body.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
            let mixed = segments[..segments.len().saturating_sub(1)]
                .iter()
                .any(|s| {
                    s.chars().any(|c| {
                        c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '_'
                    })
                });
            let long_final = segments
                .last()
                .is_some_and(|s| s.trim_end_matches('=').len() >= 8);
            let first_two_long = segments.len() >= 2
                && segments[0].trim_end_matches('=').len() >= 8
                && segments[1].trim_end_matches('=').len() >= 4;
            let count_ok = matches!(segments.len(), 2 | 3 | 5)
                && (segments.len() != 5
                    || segments
                        .iter()
                        .filter(|s| s.trim_end_matches('=').len() >= 4)
                        .count()
                        >= 3);
            if shape_ok && count_ok && first_two_long && jwt.len() >= 20 && (mixed || long_final) {
                return "<id>".into();
            }
        }
        let (digit, alpha) = (
            core.chars().any(|c| c.is_ascii_digit()),
            core.chars().any(|c| c.is_ascii_alphabetic()),
        );
        let hexish = core.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
        if (core.len() >= 8 && digit && alpha && hexish)
            || core
                .get(..2)
                .map_or(false, |p| p.eq_ignore_ascii_case("0x"))
        {
            return "<id>".into();
        }
        if digit && !alpha {
            return "<n>".into();
        }
        let (mut out, mut in_digits) = (String::new(), false);
        for c in core.chars() {
            if c.is_ascii_digit() {
                if !in_digits {
                    out.push_str("<n>");
                }
                in_digits = true;
            } else {
                in_digits = false;
                out.extend(c.to_lowercase());
            }
        }
        out
    }
    // Secret/email redaction (proof15): fingerprints are
    // for grouping/sharing log lines, but credential
    // assignments, auth headers and email addresses must
    // not pass through verbatim. Redaction errs safe.
    fn decoded_key(key: &str) -> String {
        // Normalise obfuscation first (proof22/24):
        // percent-encoded bytes, JSON \uXXXX escapes (a
        // sensitive key with one escaped letter), other
        // backslash escapes, and fullwidth ASCII.
        let bytes = key.as_bytes();
        let hex_val = |b: u8| -> Option<u32> {
            match b {
                b'0'..=b'9' => Some((b - b'0') as u32),
                b'a'..=b'f' => Some((b - b'a' + 10) as u32),
                b'A'..=b'F' => Some((b - b'A' + 10) as u32),
                _ => None,
            }
        };
        let mut decoded = String::with_capacity(key.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let v = hex_val(bytes[i + 1]).unwrap() * 16 + hex_val(bytes[i + 2]).unwrap();
                decoded.push(v as u8 as char);
                i += 3;
            } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'u'
                    && i + 5 < bytes.len()
                    && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
                {
                    let unit = bytes[i + 2..i + 6]
                        .iter()
                        .fold(0u32, |acc, &b| acc * 16 + hex_val(b).unwrap());
                    i += 6;
                    if (0xd800..0xdc00).contains(&unit)
                        && i + 5 < bytes.len()
                        && bytes[i] == b'\\'
                        && bytes[i + 1] == b'u'
                        && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
                    {
                        let low = bytes[i + 2..i + 6]
                            .iter()
                            .fold(0u32, |acc, &b| acc * 16 + hex_val(b).unwrap());
                        if (0xdc00..0xe000).contains(&low) {
                            i += 6;
                            let c = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                            if let Some(c) = char::from_u32(c) {
                                decoded.push(c);
                            }
                            continue;
                        }
                    }
                    if let Some(c) = char::from_u32(unit) {
                        decoded.push(c);
                    }
                } else {
                    let esc = bytes[i + 1] as char;
                    decoded.push(match esc {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        'b' => '\u{0008}',
                        'f' => '\u{000c}',
                        other => other,
                    });
                    i += 2;
                }
            } else {
                let ch_len = key[i..].chars().next().map_or(1, |c| c.len_utf8());
                decoded.push_str(&key[i..i + ch_len]);
                i += ch_len;
            }
        }
        decoded
            .chars()
            .map(|c| match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                _ => c,
            })
            .collect()
    }
    fn sensitive_key(key: &str) -> bool {
        let decoded = decoded_key(key);
        let lower = decoded.to_lowercase();
        let norm: String = lower
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        // Segment-aware *_key / *_code suffix (proof24:
        // client_key, auth_code and friends matched no
        // word), without matching e.g. `monkey`.
        let segments: Vec<&str> = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        let segment_suffix =
            segments.len() >= 2 && matches!(segments[segments.len() - 1], "key" | "code");
        // CamelCase clientKey / authCode.
        let trimmed = decoded.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let camel_suffix = ["Key", "Code"].iter().any(|suffix| {
            trimmed.len() > suffix.len()
                && trimmed.ends_with(suffix)
                && trimmed[..trimmed.len() - suffix.len()]
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
        // Doubled-letter obfuscation collapses away:
        // a key whose decoded form doubles a letter of a
        // sensitive word still matches (proof24 escaped
        // key decodes with a doubled letter).
        let collapse = |text: &str| -> String {
            let mut out = String::with_capacity(text.len());
            for c in text.chars() {
                if out.chars().last() != Some(c) {
                    out.push(c);
                }
            }
            out
        };
        let collapsed = collapse(&norm);
        // Contains, not just suffix (proof22):
        // `aws_secret_access_key`, `token_value`,
        // `password_hash`, `private_key_id` and friends
        // merely contain the sensitive word.
        // Concatenated lowercase *key/*code with no segment
        // or camel boundary (proof25: passkey, authcode).
        // Length floor keeps monkey/hockey/barcode/unicode
        // out.
        let concat_suffix = (norm.ends_with("key") && norm.len() >= 7)
            || (norm.ends_with("code") && norm.len() >= 8);
        segment_suffix
            || camel_suffix
            || concat_suffix
            || [
                "password",
                "passwd",
                "passphrase",
                "passcode",
                "secret",
                "token",
                "apikey",
                "credential",
                "privatekey",
                "signingkey",
                "encryptionkey",
                "accesskey",
                "masterkey",
                "authkey",
                "session",
                "cookie",
                "authorization",
                "signature",
                "otp",
                "private",
                "csrf",
                "xsrf",
                "jwt",
                "sshkey",
                "gpgkey",
                "deploykey",
                "rsakey",
                "hostkey",
                // Seed-phrase family (proof24).
                "seedphrase",
                "recoveryphrase",
                "mnemonic",
                "keystore",
                // Authentication / assertion family and
                // payment vocabulary (proof25).
                "authenticat",
                "assertion",
                "codeverifier",
                "samlresponse",
                "creditcard",
                "cvv",
                "pwdhash",
                "passhash",
            ]
            .iter()
            .any(|word| norm.contains(word) || collapsed.contains(&collapse(word)))
            || matches!(
                norm.as_str(),
                "pwd"
                    | "auth"
                    | "bearer"
                    | "basic"
                    | "key"
                    | "pin"
                    | "pass"
                    | "psk"
                    | "mfa"
                    | "2fa"
                    | "mac"
            )
            || ["pass", "pwd", "auth", "pin"]
                .iter()
                .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
    }
    fn cookie_key(key: &str) -> bool {
        let decoded = decoded_key(key).to_lowercase();
        decoded
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .contains("cookie")
    }
    fn authorization_key(key: &str) -> bool {
        let decoded = decoded_key(key).to_lowercase();
        let norm: String = decoded
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        norm.contains("authorization")
            || decoded
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|segment| segment == "auth")
    }
    // HTTP auth schemes whose following token(s) are
    // credentials. Returns Some(true) for schemes taking
    // `key=value` parameters, Some(false) for a single
    // credential blob, None for non-schemes.
    fn auth_scheme(word: &str) -> Option<bool> {
        let scheme = word
            .trim_matches(|c| {
                matches!(
                    c,
                    ',' | ';'
                        | ':'
                        | '"'
                        | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                )
            })
            .to_ascii_lowercase();
        match scheme.as_str() {
            "bearer" | "basic" | "negotiate" | "ntlm" | "oauth" | "oauth2" | "token" | "apikey"
            | "api-key" | "hmac" | "signature" | "jwt" | "dpop" | "kerberos" | "saml" | "saml2"
            | "spnego" | "gssapi" | "openid" | "oidc" | "wsse" | "x509" | "certificate"
            | "mtls" | "psk" | "srp" | "eap" | "radius" | "ldap" | "aws" | "azure" | "gcp"
            | "scram" | "chap" | "cram-md5" => Some(false),
            "digest" | "hoba" | "hawk" | "mutual" | "vapid" | "aws4-hmac-sha256"
            | "scram-sha-1" | "scram-sha-256" => Some(true),
            _ => None,
        }
    }
    // A word that could be an unlisted auth scheme after
    // an Authorization key (proof24 err-safe handling).
    fn scheme_like(word: &str) -> bool {
        let core = word.trim_matches(|c| {
            matches!(
                c,
                ',' | ';' | ':' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']'
            )
        });
        core.len() >= 2
            && core.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && core
                .chars()
                .all(|c| c.is_ascii_alphabetic() || matches!(c, '-' | '_' | '.'))
    }
    // Bare (no `Authorization:` context) scheme words that
    // arm redaction on their own (main proof23 landing).
    // Ambiguous additions (`token`, `signature`, `jwt`, …)
    // are ordinary words outside that context: `token
    // bucket refilled` must stay readable (proof15 guard),
    // while `Authorization: Token <x>` still redacts via
    // `auth_scheme` above.
    fn bare_auth_scheme(word: &str) -> Option<bool> {
        let scheme = word
            .trim_matches(|c| {
                matches!(
                    c,
                    ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\''
                )
            })
            .to_ascii_lowercase();
        match scheme.as_str() {
            // Rare scheme names are not ordinary prose, so
            // they arm bare too (proof24 `DPoP <secret>`);
            // only genuinely ambiguous words (`token`,
            // `signature`, `jwt`, `certificate`, cloud
            // names) stay contextual.
            "bearer" | "basic" | "negotiate" | "ntlm" | "oauth" | "oauth2" | "dpop"
            | "kerberos" | "saml" | "saml2" | "spnego" | "gssapi" | "wsse" | "x509" | "mtls"
            | "psk" | "srp" | "eap" | "radius" | "ldap" | "scram" | "chap" | "cram-md5"
            | "hmac" | "apikey" | "api-key" | "openid" | "oidc" => Some(false),
            "digest" | "hoba" | "hawk" | "mutual" | "vapid" | "aws4-hmac-sha256"
            | "scram-sha-1" | "scram-sha-256" => Some(true),
            _ => None,
        }
    }
    // Value-shaped token for bare-key adjacency (proof24)
    // unioned with main's readability guard: a plain
    // single-case alphabetic word (`password expired`)
    // stays readable, while digit/symbol/mixed-case or
    // quoted/bracketed values redact.
    fn secret_shaped(token: &str) -> bool {
        if token.starts_with(['"', '\'', '`', '(', '[', '{', '<']) {
            return true;
        }
        let core = token.trim_matches(|c| {
            matches!(
                c,
                ',' | ';' | ':' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        if core.is_empty() {
            return false;
        }
        let has_digit = core.chars().any(|c| c.is_ascii_digit());
        let has_symbol = core
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'));
        let mixed_case = core.chars().any(|c| c.is_ascii_lowercase())
            && core.chars().any(|c| c.is_ascii_uppercase());
        has_digit || has_symbol || mixed_case
    }
    fn email_like(value: &str) -> bool {
        // Percent-encoded / fullwidth @, repeated trailing
        // punctuation, and /path or ?query suffixes
        // (proof24), plus angle-bracketed and
        // sentence-final forms (proof22).
        let decoded = value
            .replace("%40", "@")
            .replace("%40".to_ascii_lowercase().as_str(), "@")
            .replace('\u{ff20}', "@");
        let decoded = decoded.replace("%2E", ".").replace("%2e", ".");
        let head = decoded.split(['/', '?', '#']).next().unwrap_or(&decoded);
        let core = head.trim_matches(|c| {
            matches!(
                c,
                ',' | ';'
                    | ':'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '<'
                    | '>'
                    | '{'
                    | '}'
                    | '.'
                    | '!'
                    | '"'
                    | '\''
                    | '`'
            )
        });
        match core.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && domain.chars().any(|c| c.is_alphanumeric())
                    && domain.chars().all(|c| {
                        c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '[' | ']' | ':')
                    })
                    && !domain.starts_with(['.', '-'])
                    && !domain.ends_with(['.', '-'])
            }
            None => false,
        }
    }
    fn contains_unescaped(s: &str, delim: char) -> bool {
        let mut escaped = false;
        for c in s.chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == delim {
                return true;
            }
        }
        false
    }
    fn find_unescaped(s: &str, delim: char) -> Option<usize> {
        let mut escaped = false;
        for (i, c) in s.char_indices() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == delim {
                return Some(i);
            }
        }
        None
    }
    // Closing delimiter for a value that opens a quoted /
    // bracketed span not closed within this token
    // (proof24: backtick and brackets, not just quotes).
    fn unclosed_delim(value: &str) -> Option<char> {
        let open = value.chars().next()?;
        let close = match open {
            '"' | '\'' | '`' => open,
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            _ => return None,
        };
        if contains_unescaped(&value[open.len_utf8()..], close) {
            None
        } else {
            Some(close)
        }
    }
    // Inspect the raw token before pair/query rewriting
    // erases an opening quote (proof24): a sensitive
    // assignment whose value opens an unclosed quoted /
    // bracketed span arms continuation swallowing.
    fn sensitive_continuation(raw: &str) -> Option<char> {
        for (i, sep) in raw.char_indices() {
            if !matches!(
                sep,
                '=' | ':' | '-' | '/' | '|' | '(' | '[' | '{' | ',' | ';' | '&' | '+' | '`' | '<'
            ) {
                continue;
            }
            // Candidate key: trailing key chars before the
            // separator, skipping a closing quote/bracket
            // (`"password":...`).
            let mut end = i;
            while end > 0 && raw[..end].ends_with(['"', '\'', '`', ']', '}', ')']) {
                end -= 1;
            }
            let mut start = end;
            while start > 0 {
                let prev = raw[..start].chars().last()?;
                if prev.is_ascii_alphanumeric() || matches!(prev, '_' | '-' | '.' | '%' | '\\') {
                    start -= prev.len_utf8();
                } else {
                    break;
                }
            }
            let candidate = &raw[start..end];
            if candidate.is_empty()
                || (!sensitive_key(candidate) && auth_scheme(candidate).is_none())
            {
                continue;
            }
            let value = &raw[i + sep.len_utf8()..];
            if matches!(sep, '(' | '[' | '{' | '<') {
                let close = match sep {
                    '(' => ')',
                    '[' => ']',
                    '{' => '}',
                    _ => '>',
                };
                if !contains_unescaped(value, close) {
                    return Some(close);
                }
                continue;
            }
            if let Some(close) = unclosed_delim(value) {
                return Some(close);
            }
        }
        None
    }
    // Concatenated key<sep>value forms (proof24):
    // `password-…`, `password/…`, `password|…`,
    // `password(…)`, `Bearer,…`. Returns the rendered
    // token, an optional auth-params arm when the suffix
    // is itself a scheme, and a continuation delimiter.
    fn concat_redact(token: &str) -> Option<(String, Option<bool>, Option<char>)> {
        // Suffixes that are key vocabulary, not values:
        // `secret-key`, `password-hash` are bare keys.
        const KEY_WORDS: &[&str] = &[
            "key",
            "token",
            "hash",
            "secret",
            "password",
            "passwd",
            "code",
            "id",
            "value",
            "cookie",
            "auth",
            "credential",
            "credentials",
            "session",
            "signature",
            "cert",
            "certificate",
            "file",
            "path",
            "name",
            "type",
            "reset",
            "policy",
            "expiry",
            "expiration",
            "age",
            "length",
            "strength",
            "field",
            "header",
            "parameter",
            "param",
            "phrase",
            "store",
            "access",
            "refresh",
            "private",
            "public",
            "api",
            "client",
            "user",
            "account",
            "login",
            "change",
            "current",
            "new",
            "old",
            "confirm",
            "confirmation",
            "verification",
            "verify",
            "recovery",
            "backup",
            "master",
            "signing",
            "encryption",
            "webhook",
            "bearer",
            "basic",
            "digest",
            "oauth",
            "saml",
            "assertion",
            "verifier",
            "response",
            "request",
        ];
        for (i, sep) in token.char_indices() {
            // Percent-encoded `=`/`:` separator (proof25:
            // `password%3D…` leaked verbatim).
            if sep == '%' {
                let rest = &token[i + 1..];
                if rest.len() > 2
                    && (rest[..2].eq_ignore_ascii_case("3d")
                        || rest[..2].eq_ignore_ascii_case("3a"))
                {
                    let prefix = &token[..i];
                    let trailing = prefix
                        .split(|c: char| {
                            !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '%' | '\\'))
                        })
                        .filter(|s| !s.is_empty())
                        .last()
                        .unwrap_or(prefix);
                    if sensitive_key(prefix) || auth_scheme(trailing).is_some() {
                        return Some((
                            format!("{}%{}<redacted>", map_token(prefix), &rest[..2]),
                            None,
                            unclosed_delim(&rest[2..]),
                        ));
                    }
                }
                continue;
            }
            if !matches!(
                sep,
                '-' | '/'
                    | '|'
                    | '('
                    | '['
                    | '{'
                    | ','
                    | ';'
                    | '&'
                    | '+'
                    | '`'
                    | '<'
                    // proof25: `password.…`, `password_…`,
                    // `password~…`, `password#…`,
                    // `(password)…`, `<password>…</password>`.
                    | '.'
                    | '_'
                    | '~'
                    | '#'
                    | ')'
                    | ']'
                    | '}'
                    | '>'
            ) {
                continue;
            }
            let prefix = &token[..i];
            let suffix = &token[i + sep.len_utf8()..];
            if prefix.is_empty() || suffix.is_empty() {
                continue;
            }
            let trailing = prefix
                .split(|c: char| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '%' | '\\'))
                })
                .filter(|s| !s.is_empty())
                .last()
                .unwrap_or(prefix);
            if !sensitive_key(prefix) && auth_scheme(trailing).is_none() {
                continue;
            }
            let suffix_core = suffix.trim_matches(|c| {
                matches!(
                    c,
                    '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
                )
            });
            if suffix_core.is_empty() {
                continue;
            }
            // `Authorization-Bearer …`: suffix is the
            // scheme, the credential is the next token.
            if let Some(params) = auth_scheme(suffix_core) {
                return Some((
                    format!(
                        "{}{}{}",
                        map_token(prefix),
                        sep,
                        suffix_core.to_ascii_lowercase()
                    ),
                    Some(params),
                    None,
                ));
            }
            if authorization_key(trailing) && scheme_like(suffix_core) {
                // Unknown scheme after Authorization-:
                // redact it and arm for the credential.
                return Some((
                    format!("{}{}<redacted>", map_token(prefix), sep),
                    Some(false),
                    None,
                ));
            }
            let suffix_words: Vec<String> = suffix_core
                .to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if !suffix_words.is_empty()
                && suffix_words.iter().all(|w| KEY_WORDS.contains(&w.as_str()))
            {
                continue;
            }
            let cont = unclosed_delim(suffix).or_else(|| match sep {
                '(' if !contains_unescaped(suffix, ')') => Some(')'),
                '[' if !contains_unescaped(suffix, ']') => Some(']'),
                '{' if !contains_unescaped(suffix, '}') => Some('}'),
                '<' if !contains_unescaped(suffix, '>') => Some('>'),
                _ => None,
            });
            let rendered = match sep {
                '(' if suffix.ends_with(')') => {
                    format!("{}(<redacted>)", map_token(prefix))
                }
                '[' if suffix.ends_with(']') => {
                    format!("{}[<redacted>]", map_token(prefix))
                }
                '{' if suffix.ends_with('}') => {
                    format!("{}{{<redacted>}}", map_token(prefix))
                }
                _ => format!("{}{}<redacted>", map_token(prefix), sep),
            };
            return Some((rendered, None, cont));
        }
        None
    }
    // URL userinfo and query-string secrets.
    fn redact_url_parts(token: &str) -> String {
        let mut text = token.to_string();
        // Userinfo (proof24 generalised): scheme-ful,
        // scheme-less, single-slash and scheme-colon
        // forms all reduce to a `user:pass@host` segment;
        // find the segment before the first @ (or %40)
        // and redact it when it carries a colon.
        let at_plain = text.find('@').map(|i| (i, 1usize));
        let at_encoded = text.to_ascii_lowercase().find("%40").map(|i| (i, 3usize));
        let at = match (at_plain, at_encoded) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some((at, at_len)) = at {
            let start = text[..at]
                .rfind([
                    '/', '?', '#', '&', ';', ',', '|', '+', '(', '[', '{', '<', '"', '\'', '`', '=',
                ])
                .map(|i| i + 1)
                .unwrap_or(0);
            let host_ok = text[at + at_len..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric());
            if host_ok && text[start..at].contains(':') {
                text.replace_range(start..at, "<redacted>");
            }
        }
        // Query pairs, fragment pairs, and bare pair
        // tokens. Pair delimiters include | + and a
        // colon that introduces another pair (proof24).
        fn redact_pairs(span: &str) -> String {
            fn colon_is_pair_sep(rest: &str, i: usize) -> bool {
                let following = &rest[i + 1..];
                let key_len = following
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
                    .map(|c| c.len_utf8())
                    .sum::<usize>();
                if key_len == 0 {
                    return false;
                }
                let after = &following[key_len..];
                after.starts_with('=')
                    || (after.starts_with(':') && sensitive_key(&following[..key_len]))
            }
            let mut out = String::with_capacity(span.len());
            let mut rest = span;
            // A bare sensitive key / auth scheme pair arms
            // redaction of the following pair.
            let mut pending_pair = false;
            loop {
                let mut split = None;
                for (i, c) in rest.char_indices() {
                    if matches!(c, '&' | ';' | ',' | '|' | '+')
                        || (c == ':' && colon_is_pair_sep(rest, i))
                    {
                        split = Some(i);
                        break;
                    }
                }
                let (pair, sep, tail) = match split {
                    Some(i) => (&rest[..i], Some(&rest[i..i + 1]), &rest[i + 1..]),
                    None => (rest, None, ""),
                };
                if pending_pair {
                    pending_pair = false;
                    out.push_str("<redacted>");
                } else {
                    match pair.split_once(['=', ':']) {
                        Some((key, _)) if sensitive_key(key) => {
                            out.push_str(key);
                            out.push_str("=<redacted>");
                        }
                        _ => match concat_redact(pair) {
                            Some((rendered, arm, _)) => {
                                out.push_str(&rendered);
                                pending_pair = arm.is_some();
                            }
                            None => {
                                out.push_str(pair);
                                let core = pair.trim_matches(|c| {
                                    matches!(
                                        c,
                                        ',' | ';'
                                            | '('
                                            | '['
                                            | '{'
                                            | '"'
                                            | '\''
                                            | '`'
                                            | '<'
                                            | '>'
                                            | ')'
                                            | ']'
                                            | '}'
                                    )
                                });
                                if auth_scheme(core).is_some()
                                    || (sensitive_key(core) && !pair.contains(['=', ':']))
                                {
                                    pending_pair = true;
                                }
                            }
                        },
                    }
                }
                match sep {
                    Some(sep) => {
                        out.push_str(sep);
                        rest = tail;
                    }
                    None => break,
                }
            }
            out
        }
        let query_start = match text.find('?') {
            Some(i) => Some(i + 1),
            None if (text.contains(['&', ';', ',', '|', '+'])
                && (text.contains('=') || text.contains(':')))
                || (text.contains(':') && text.contains('=')) =>
            {
                Some(0)
            }
            None => None,
        };
        if let Some(start) = query_start {
            let end = text[start..]
                .find('#')
                .map(|i| start + i)
                .unwrap_or(text.len());
            let redacted = redact_pairs(&text[start..end]);
            text.replace_range(start..end, &redacted);
        }
        if let Some(hash) = text.find('#') {
            let start = hash + 1;
            if text[start..].contains('=') {
                let redacted = redact_pairs(&text[start..]);
                text.replace_range(start.., &redacted);
            }
        }
        text
    }
    // JSON-like pairs in one token (`{"password":"…"}`):
    // redact sensitive quoted-key values, skipping
    // backslash-escaped quotes when scanning (proof24).
    fn redact_json_pairs(token: &str) -> String {
        let bytes = token.as_bytes();
        let mut out = String::with_capacity(token.len());
        let mut i = 0usize;
        while i < bytes.len() {
            let quote = bytes[i];
            if quote != b'"' && quote != b'\'' {
                let ch_len = token[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push_str(&token[i..i + ch_len]);
                i += ch_len;
                continue;
            }
            let Some(rel_end) = find_unescaped(&token[i + 1..], quote as char) else {
                out.push_str(&token[i..]);
                break;
            };
            let key_end = i + 1 + rel_end;
            let key = &token[i + 1..key_end];
            let mut j = key_end + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] != b':' || !sensitive_key(key) {
                out.push_str(&token[i..=key_end]);
                i = key_end + 1;
                continue;
            }
            j += 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            // Union with main's redact-next logic: when the
            // value is not in this token (`"password":` then
            // the secret as the next token), emitting a
            // placeholder here would clear downstream
            // redaction and leak that next token. Leave the
            // key token unchanged so the caller's
            // empty-value branch arms redact_next.
            if j >= bytes.len() || matches!(bytes[j], b',' | b'}' | b']') {
                out.push_str(&token[i..j]);
                i = j;
                continue;
            }
            out.push_str(&token[i..j]);
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let vq = bytes[j];
                match find_unescaped(&token[j + 1..], vq as char) {
                    Some(rel) => {
                        out.push(vq as char);
                        out.push_str("<redacted>");
                        out.push(vq as char);
                        i = j + 1 + rel + 1;
                    }
                    None => {
                        // Unterminated quoted value continues
                        // into following tokens: keep the open
                        // quote so the caller's continuation
                        // swallows them instead of leaking.
                        out.push(vq as char);
                        out.push_str("<redacted>");
                        i = bytes.len();
                    }
                }
            } else {
                let mut k = j;
                while k < bytes.len() && !matches!(bytes[k], b',' | b'}' | b']') {
                    k += 1;
                }
                out.push_str("<redacted>");
                i = k;
            }
        }
        out
    }
    // PEM private-key header spanning several tokens
    // (dashed BEGIN ... PRIVATE KEY line). Returns the
    // token index just past the header.
    fn pem_header(tokens: &[String], start: usize, kind: &str) -> Option<usize> {
        let first = tokens.get(start)?;
        let parts: Vec<&str> = first.split('-').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 3
            && first.starts_with("--")
            && parts[0].eq_ignore_ascii_case(kind)
            && parts[parts.len() - 2].eq_ignore_ascii_case("PRIVATE")
            && parts[parts.len() - 1].eq_ignore_ascii_case("KEY")
        {
            return Some(start + 1);
        }
        if !first.starts_with("--") || !first.trim_matches('-').eq_ignore_ascii_case(kind) {
            return None;
        }
        for j in start + 1..(start + 6).min(tokens.len()) {
            let word = tokens[j].trim_matches('-');
            if word.eq_ignore_ascii_case("PRIVATE") {
                let key_tok = tokens.get(j + 1)?;
                if key_tok.trim_matches('-').eq_ignore_ascii_case("KEY") {
                    return Some(j + 2);
                }
                return None;
            }
            if word.is_empty() || !word.chars().all(|c| c.is_ascii_alphanumeric()) {
                return None;
            }
        }
        None
    }
    fn is_separator(token: &str) -> bool {
        let core = token.trim_matches(|c| matches!(c, ',' | ';'));
        matches!(core, "=" | ":" | "=>" | "->" | ":=" | "==")
            || core.eq_ignore_ascii_case("is")
            || core.eq_ignore_ascii_case("was")
            || core.eq_ignore_ascii_case("equals")
    }

    let tokens: Vec<String> = truncate_to(message, MAX_LOG_LINE_BYTES)
        .split_whitespace()
        .map(|t| {
            // Fullwidth separators hid assignments (proof22).
            t.replace('\u{ff1d}', "=").replace('\u{ff1a}', ":")
        })
        .collect();
    let mut out: Vec<String> = Vec::new();
    // Previous token was `key:` / `key=` with a sensitive
    // key (or an auth scheme): this token is the secret.
    let mut redact_next = false;
    // redact_next came from an Authorization key, so an
    // unlisted scheme-like token keeps redaction armed
    // for one more token (proof24, err safe: the scheme
    // token itself is redacted too).
    let mut redact_next_auth = false;
    // Parameter-taking auth scheme (Digest, AWS4-…):
    // following parameter tokens are credentials.
    let mut auth_params = false;
    // Previous token was a bare sensitive key: the next
    // token is its value, through an optional separator
    // (`=`, `:`, `=>`, `->`, `is`) or by plain adjacency
    // (proof24).
    let mut pending_key = false;
    let mut pending_auth = false;
    let mut pending_cookie = false;
    // Inside a Cookie/Set-Cookie header value: every
    // `name=value` pair is credential material (proof25:
    // only the first pair was consumed).
    let mut cookie_params = false;
    let mut cookie_first = false;
    // Inside a quoted/bracketed secret whose closing
    // delimiter is in a later token; swallow until an
    // unescaped closing delimiter.
    let mut redact_quoted: Option<char> = None;
    // Spaced auth-parameter assignment stage: 1 = saw
    // key, 2 = saw separator, next token is the value.
    let mut auth_param_stage = 0u8;
    // Inside a PEM private-key block: body redacted
    // until the END header (proof24).
    let mut pem = false;
    let mut pem_emitted = false;

    let mut idx = 0usize;
    while idx < tokens.len() {
        let raw_t: &str = &tokens[idx];
        idx += 1;
        if !pem {
            if let Some(end) = pem_header(&tokens, idx - 1, "BEGIN") {
                out.push(
                    tokens[idx - 1..end]
                        .iter()
                        .map(|t| map_token(t))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
                pem = true;
                pem_emitted = false;
                pending_key = false;
                redact_next = false;
                auth_params = false;
                idx = end;
                continue;
            }
        } else {
            if let Some(end) = pem_header(&tokens, idx - 1, "END") {
                out.push(
                    tokens[idx - 1..end]
                        .iter()
                        .map(|t| map_token(t))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
                pem = false;
                idx = end;
                continue;
            }
            if !pem_emitted {
                out.push("<redacted>".into());
                pem_emitted = true;
            }
            continue;
        }
        if let Some(delim) = redact_quoted {
            if contains_unescaped(raw_t, delim) {
                redact_quoted = None;
            }
            continue;
        }
        if cookie_params {
            if raw_t.contains('=') {
                let key = raw_t.split('=').next().unwrap_or("");
                let semi = if raw_t.ends_with(';') { ";" } else { "" };
                out.push(format!("{}=<redacted>{semi}", map_token(key)));
                cookie_first = false;
                continue;
            }
            if cookie_first || raw_t == ";" {
                out.push("<redacted>".into());
                cookie_first = false;
                continue;
            }
            // A token with no pair shape ends the header
            // value; fall through to normal handling.
            cookie_params = false;
        }
        // Arm continuation from the raw token before any
        // rewriting erases the opening delimiter.
        if let Some(delim) = sensitive_continuation(raw_t) {
            redact_quoted = Some(delim);
        }
        let owned;
        let t: &str = if raw_t.contains("://")
            || raw_t.starts_with("//")
            || raw_t.contains('?')
            || raw_t.contains('#')
            || raw_t.contains('@')
            || raw_t.to_ascii_lowercase().contains("%40")
            || (raw_t.contains(['&', ';', ',', '|', '+'])
                && (raw_t.contains('=') || raw_t.contains(':')))
            || (raw_t.contains(':') && raw_t.contains('='))
        {
            owned = redact_json_pairs(&redact_url_parts(raw_t));
            &owned
        } else if raw_t.contains("\":") || raw_t.contains("':") {
            owned = redact_json_pairs(raw_t);
            &owned
        } else {
            raw_t
        };
        // A sensitive assignment ending in an auth scheme
        // (`/x?Authorization=Bearer …`) arms redaction
        // for the next token even when URL rewriting
        // already replaced the scheme in `t`. An unknown
        // scheme-like value after Authorization arms too.
        let (raw_arm, raw_arm_unknown) = raw_t
            .rsplit(['?', '&', ';', '#', ',', '|', '+'])
            .next()
            .and_then(|segment| segment.split_once(['=', ':']))
            .map(|(key, value)| {
                if sensitive_key(key) {
                    (
                        auth_scheme(value),
                        authorization_key(key) && scheme_like(value),
                    )
                } else {
                    (None, false)
                }
            })
            .unwrap_or((None, false));
        if pending_key {
            pending_key = false;
            let was_auth = pending_auth;
            pending_auth = false;
            let was_cookie = pending_cookie;
            pending_cookie = false;
            if is_separator(t) {
                out.push(
                    t.trim_matches(|c| matches!(c, ',' | ';'))
                        .to_ascii_lowercase(),
                );
                if was_cookie {
                    cookie_params = true;
                    cookie_first = true;
                } else {
                    redact_next = true;
                    redact_next_auth = was_auth;
                }
                continue;
            }
            if was_cookie {
                // `Cookie a=1 b=...` adjacency (proof25
                // union): this token is the first pair;
                // stay in cookie-params mode for the rest.
                cookie_params = true;
                cookie_first = false;
                if let Some((key, _)) = t.split_once('=') {
                    let semi = if t.ends_with(';') { ";" } else { "" };
                    out.push(format!("{}=<redacted>{semi}", map_token(key)));
                } else {
                    out.push("<redacted>".into());
                }
                continue;
            }
            if let Some(params) = auth_scheme(t) {
                out.push(
                    t.trim_matches(|c| {
                        matches!(
                            c,
                            ',' | ';' | ':' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']'
                        )
                    })
                    .to_ascii_lowercase(),
                );
                redact_next = true;
                auth_params = params;
                redact_next_auth = false;
                continue;
            }
            if was_auth && scheme_like(t) {
                out.push("<redacted>".into());
                redact_next = true;
                redact_next_auth = false;
                continue;
            }
            // `password =value` / `password :value`: the
            // separator is glued to the value (main).
            if let Some(value) = t.strip_prefix(['=', ':']) {
                let sep = &t[..1];
                if value.is_empty() {
                    out.push(sep.to_string());
                    redact_next = true;
                    redact_next_auth = was_auth;
                } else if let Some(params) = auth_scheme(value) {
                    out.push(format!(
                        "{sep}{}",
                        value
                            .trim_matches(|c| {
                                matches!(
                                    c,
                                    ',' | ';'
                                        | ':'
                                        | '"'
                                        | '\''
                                        | '`'
                                        | '<'
                                        | '>'
                                        | '('
                                        | ')'
                                        | '['
                                        | ']'
                                        | '{'
                                        | '}'
                                )
                            })
                            .to_ascii_lowercase()
                    ));
                    redact_next = true;
                    auth_params = params;
                    redact_next_auth = false;
                } else {
                    if let Some(delim) = unclosed_delim(value) {
                        redact_quoted = Some(delim);
                    }
                    out.push(format!("{sep}<redacted>"));
                }
                continue;
            }
            // Plain adjacency (proof24): this token is the
            // value, but only when secret-shaped; a plain
            // word (`password expired`, proof15 guard on
            // main) falls through as ordinary prose.
            if secret_shaped(t) || unclosed_delim(t).is_some() {
                if let Some(delim) = unclosed_delim(t) {
                    redact_quoted = Some(delim);
                }
                out.push("<redacted>".into());
                continue;
            }
        }
        if redact_next {
            if auth_params {
                let key_shaped = |key: &str| {
                    !key.is_empty()
                        && key
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                };
                if auth_param_stage == 2 {
                    auth_param_stage = 0;
                    if let Some(delim) = unclosed_delim(t) {
                        redact_quoted = Some(delim);
                    }
                    out.push("<redacted>".into());
                    continue;
                }
                if auth_param_stage == 1 {
                    if t == "=" || t == ":" {
                        out.push(t.to_string());
                        auth_param_stage = 2;
                        continue;
                    }
                    auth_param_stage = 0;
                    if let Some(delim) = unclosed_delim(t) {
                        redact_quoted = Some(delim);
                    }
                    out.push("<redacted>".into());
                    continue;
                }
                // `key=value`, `key:value` and bare `key:`
                // parameter forms (proof24: Digest
                // `response:` ended parameter state).
                if let Some(sep) = t.find(['=', ':']) {
                    let (key, rest) = t.split_at(sep);
                    let value = &rest[1..];
                    let key_core =
                        key.trim_matches(|c| matches!(c, ',' | ';' | '"' | '\'' | '`' | '(' | '['));
                    if key_shaped(key_core) {
                        if value.is_empty() {
                            out.push(format!("{}{}", map_token(key_core), &rest[..1]));
                            auth_param_stage = 2;
                        } else {
                            if let Some(delim) = unclosed_delim(value) {
                                redact_quoted = Some(delim);
                            }
                            out.push(format!("{}{}<redacted>", map_token(key_core), &rest[..1]));
                        }
                        continue;
                    }
                }
                let key_core =
                    t.trim_matches(|c| matches!(c, ',' | ';' | '"' | '\'' | '`' | '(' | '['));
                if key_shaped(key_core) {
                    out.push(map_token(key_core));
                    auth_param_stage = 1;
                    continue;
                }
                auth_params = false;
                redact_next = false;
                redact_next_auth = false;
                // Fall through: past the header value.
            } else {
                if is_separator(t) {
                    out.push(
                        t.trim_matches(|c| matches!(c, ',' | ';'))
                            .to_ascii_lowercase(),
                    );
                    continue;
                }
                redact_next = false;
                if let Some(params) = auth_scheme(t) {
                    out.push(
                        t.trim_matches(|c| {
                            matches!(
                                c,
                                ',' | ';'
                                    | ':'
                                    | '"'
                                    | '\''
                                    | '`'
                                    | '<'
                                    | '>'
                                    | '('
                                    | ')'
                                    | '['
                                    | ']'
                            )
                        })
                        .to_ascii_lowercase(),
                    );
                    redact_next = true;
                    auth_params = params;
                    redact_next_auth = false;
                } else if redact_next_auth && scheme_like(t) {
                    // Unlisted scheme: redact it and stay
                    // armed for the real credential.
                    out.push("<redacted>".into());
                    redact_next = true;
                    redact_next_auth = false;
                } else {
                    redact_next_auth = false;
                    if let Some(delim) = unclosed_delim(t) {
                        redact_quoted = Some(delim);
                    }
                    out.push("<redacted>".into());
                }
                continue;
            }
        }
        if t.starts_with(['"', '\'', '`']) {
            // Quoted scheme / sensitive key still arms
            // redaction for what follows.
            let core = t.trim_matches(|c| {
                matches!(
                    c,
                    ',' | ';' | ':' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']'
                )
            });
            if let Some(params) = auth_scheme(core) {
                out.push(core.to_ascii_lowercase());
                redact_next = true;
                auth_params = params;
            } else {
                if sensitive_key(core) {
                    // `"password":` / `"password"=` glue the
                    // separator to the quoted key: the next
                    // token is the value whatever its shape
                    // (main arms redact_next via its
                    // key=value branch; proof15 form). A
                    // quoted Cookie key arms cookie-params
                    // mode instead (proof25 union).
                    let glued_sep = t
                        .trim_matches(|c| matches!(c, ',' | ';' | '"' | '\'' | '`'))
                        .ends_with([':', '=']);
                    if glued_sep {
                        if cookie_key(core) {
                            cookie_params = true;
                            cookie_first = true;
                        } else {
                            redact_next = true;
                            redact_next_auth = authorization_key(core);
                        }
                    } else {
                        pending_key = true;
                        pending_auth = authorization_key(core);
                        pending_cookie = cookie_key(core);
                    }
                }
                if t.starts_with(['"', '`']) {
                    if let Some(delim) = unclosed_delim(t) {
                        redact_quoted = Some(delim);
                    }
                }
                out.push("<str>".into());
            }
            continue;
        }
        // `key=value` / `key:value` / bare `key:` forms.
        let sep = t.find(['=', ':']);
        if let Some(sep) = sep {
            let (key, rest) = t.split_at(sep);
            let value = &rest[1..];
            let key_core = key.trim_matches(|c| {
                matches!(
                    c,
                    ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`' | '<' | '>'
                )
            });
            if !key_core.is_empty() && sensitive_key(key_core) {
                if cookie_key(key_core) {
                    if value.is_empty() {
                        out.push(format!("{}{}", map_token(key), &rest[..1]));
                    } else {
                        out.push(format!("{}{}<redacted>", map_token(key), &rest[..1]));
                    }
                    cookie_params = true;
                    cookie_first = value.is_empty();
                    continue;
                }
                if value.is_empty() {
                    out.push(format!("{}{}", map_token(key_core), &rest[..1]));
                    redact_next = true;
                    redact_next_auth = authorization_key(key_core);
                } else if let Some(params) = auth_scheme(value) {
                    out.push(format!(
                        "{}{}{}",
                        map_token(key_core),
                        &rest[..1],
                        value
                            .trim_matches(|c| {
                                matches!(c, ',' | ';' | '"' | '\'' | '`' | '<' | '>')
                            })
                            .to_ascii_lowercase()
                    ));
                    redact_next = true;
                    auth_params = params;
                    redact_next_auth = false;
                } else {
                    if let Some(delim) = unclosed_delim(value) {
                        redact_quoted = Some(delim);
                    }
                    out.push(format!("{}{}<redacted>", map_token(key_core), &rest[..1]));
                    if let Some(params) = raw_arm {
                        redact_next = true;
                        auth_params = params;
                    } else if raw_arm_unknown || (authorization_key(key_core) && scheme_like(value))
                    {
                        // Unknown scheme (or direct alpha
                        // credential) already redacted;
                        // arm one more token, err safe.
                        redact_next = true;
                        redact_next_auth = false;
                    }
                }
                continue;
            }
            if !key_core.is_empty() && email_like(value) {
                out.push(format!("{}{}<email>", map_token(key_core), &rest[..1]));
                continue;
            }
        }
        if let Some((rendered, arm, cont)) = concat_redact(t) {
            out.push(rendered);
            if let Some(delim) = cont {
                redact_quoted = Some(delim);
            }
            if let Some(params) = arm {
                redact_next = true;
                auth_params = params;
            }
            continue;
        }
        if email_like(t) {
            out.push("<email>".into());
            continue;
        }
        let mapped = map_token(t);
        // Bare scheme words arm only when unambiguous
        // (main proof23 landing); ambiguous words like
        // `token` stay readable outside Authorization
        // context.
        let scheme = bare_auth_scheme(t);
        if let Some(params) = scheme {
            redact_next = true;
            auth_params = params;
        }
        if let Some(params) = raw_arm {
            redact_next = true;
            auth_params = params;
        } else if raw_arm_unknown {
            redact_next = true;
            redact_next_auth = false;
        }
        let bare = t.trim_matches(|c| {
            matches!(
                c,
                ',' | ';' | '(' | '[' | ')' | ']' | '{' | '}' | '"' | '\'' | '`' | '<' | '>'
            )
        });
        if scheme.is_none() && !bare.contains(['=', ':']) && sensitive_key(bare) {
            pending_key = true;
            pending_auth = authorization_key(bare);
            pending_cookie = cookie_key(bare);
        }
        if !mapped.is_empty() {
            out.push(mapped);
        }
    }
    truncate_to(&out.join(" "), 1024).into()
}
pub fn top_fingerprints(rs: &[LogRecord], limit: usize, errors_only: bool) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in rs.iter().take(MAX_LOG_LINES) {
        if !errors_only || r.level.is_error() {
            *counts.entry(fingerprint_message(&r.message)).or_insert(0) += 1;
        }
    }
    let mut out: Vec<_> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    out.truncate(limit);
    out
}
#[derive(Debug, Clone, PartialEq)]
pub struct Burst {
    pub start_epoch: i64,
    pub end_epoch: i64,
    pub error_count: usize,
}
pub fn detect_bursts(rs: &[LogRecord], bucket: i64, k: f64, min: usize) -> Vec<Burst> {
    if bucket <= 0 || !k.is_finite() || k < 0.0 {
        return Vec::new();
    }
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for epoch in rs
        .iter()
        .take(MAX_LOG_LINES)
        .filter(|r| r.level.is_error())
        .filter_map(|r| r.epoch_seconds)
    {
        *counts.entry(epoch.div_euclid(bucket)).or_insert(0) += 1;
    }
    let (Some(&first), Some(&last)) = (counts.keys().next(), counts.keys().next_back()) else {
        return Vec::new();
    };
    let n = match last.checked_sub(first).and_then(|s| s.checked_add(1)) {
        Some(n) if (2..=MAX_TIME_BUCKETS as i64).contains(&n) => n as f64,
        _ => return Vec::new(),
    };
    let total: usize = counts.values().sum();
    let mean = total as f64 / n;
    let sumsqr: f64 = counts.values().map(|&c| (c as f64).powi(2)).sum();
    let var = (sumsqr / n - mean * mean).max(0.0);
    let threshold = mean + k * var.sqrt();
    counts
        .iter()
        .filter(|(_, &c)| c >= min.max(1) && c as f64 > threshold)
        .map(|(&i, &c)| Burst {
            start_epoch: i.saturating_mul(bucket),
            end_epoch: i.saturating_add(1).saturating_mul(bucket),
            error_count: c,
        })
        .collect()
}
pub fn filter_records<'a>(
    rs: &'a [LogRecord],
    min: Option<LogLevel>,
    from: Option<i64>,
    to: Option<i64>,
    needle: Option<&str>,
) -> Vec<&'a LogRecord> {
    // Proof19: every other log consumer caps at
    // MAX_LOG_LINES; this scanned (and lowercased) the
    // whole forged slice, however large.
    if needle.is_some_and(|s| s.len() > MAX_LOG_LINE_BYTES) {
        return Vec::new();
    }
    let needle = needle.map(|s| s.to_ascii_lowercase());
    rs.iter()
        .take(MAX_LOG_LINES)
        .filter(|r| {
            min.map_or(true, |m| r.level >= m)
                && from.map_or(true, |f| r.epoch_seconds.map_or(false, |e| e >= f))
                && to.map_or(true, |t| r.epoch_seconds.map_or(false, |e| e <= t))
                && needle.as_ref().map_or(true, |n| {
                    truncate_to(&r.message, MAX_LOG_LINE_BYTES)
                        .to_ascii_lowercase()
                        .contains(n.as_str())
                })
        })
        .collect()
}
pub fn render_summary(rs: &[LogRecord]) -> String {
    // Cap once (proof20): counts scanned the whole forged
    // slice while top_fingerprints capped, so the summary
    // claimed counts its fingerprints never covered.
    let rs = &rs[..rs.len().min(MAX_LOG_LINES)];
    let errors = rs.iter().filter(|r| r.level.is_error()).count();
    let warnings = rs.iter().filter(|r| r.level == LogLevel::Warn).count();
    let mut lines = vec![format!(
        "Log summary: {} records, {errors} errors, {warnings} warnings",
        rs.len()
    )];
    let fingerprints = top_fingerprints(rs, 5, true);
    if !fingerprints.is_empty() {
        lines.push("Top error fingerprints:".into());
        lines.extend(fingerprints.iter().map(|(f, c)| format!("  {c}x {f}")));
    }
    cap_output(lines.join("\n") + "\n")
}
#[cfg(test)]
mod tests {
    use super::LogLevel::*;
    use super::*;
    macro_rules! t {
        ($name:ident, $body:block) => {
            #[test]
            fn $name() $body
        };
    }
    fn bib(s: &str) -> BibDatabase {
        parse_bibtex(s).unwrap()
    }
    fn log(s: &str) -> LogParseOutcome {
        parse_log(s, 2026).unwrap()
    }
    fn first(s: &str) -> LogRecord {
        log(s).records.into_iter().next().unwrap()
    }
    fn entry(s: &str) -> BibEntry {
        bib(s).entries.into_iter().next().unwrap()
    }
    fn diag(db: &BibDatabase, n: &str) -> bool {
        db.diagnostics.iter().any(|d| d.message.contains(n))
    }
    fn rec(level: LogLevel, epoch: i64, source: &str, msg: &str) -> LogRecord {
        LogRecord {
            level,
            epoch_seconds: Some(epoch),
            source: source.into(),
            message: msg.into(),
            ..Default::default()
        }
    }
    t!(bib_basic, {
        let db = bib("@string{j={J}}\n@preamble{{x}}\n@comment{ignore {me}}\n\
            @Article{S, Journal=j # { (s)}, Year=2020}");
        let re = bib("@string{a={One}}\n@string{a={Two}}\n@misc{x, title=a}");
        assert!(
            db.diagnostics.is_empty()
                && db.entries[0].get("journal") == Some("J (s)")
                && re.entries[0].get("title") == Some("Two")
        );
    });
    t!(bib_values, {
        let db = bib("@misc{a, title={The {Rust} Book}, note=\"a {quoted} v\", \
                      year=1999, journal=unknownmacro}");
        let e = &db.entries[0];
        assert!(e.get("title") == Some("The Rust Book") && diag(&db, "undefined"));
    });
    t!(bib_duplicates, {
        let db = bib("@misc{a, title={One}, title={Two}}\n@misc{A, title={Three}}");
        assert!(diag(&db, "duplicate key") && diag(&db, "duplicate field"));
    });
    t!(bib_hostile, {
        assert!(
            bib("").entries.is_empty() && parse_bibtex(&"x".repeat(MAX_INPUT_BYTES + 1)).is_err()
        );
        let deep = format!("@misc{{a, title={{{}}}}}", "{".repeat(200));
        let src: String = (0..MAX_BIB_ENTRIES + 5)
            .map(|i| format!("@misc{{k{i},}}\n"))
            .collect();
        assert!(diag(&bib(&deep), "depth") && bib(&src).entries.len() == MAX_BIB_ENTRIES);
    });
    t!(bib_multibyte_recovery, {
        let e = entry("@misc{a, title={Über Café ☕}}");
        let db = bib("@article{bad, title = }\n@misc{good, title={T}}");
        assert!(
            e.get("title") == Some("Über Café ☕") && db.entries.iter().any(|e| e.key == "good")
        );
    });
    t!(crossref_inherits, {
        let mut db = bib("@proceedings{p, title={Proc}, year={2020}}\n\
            @inproceedings{x, author={Smith, J}, title={Paper}, crossref={p}}");
        let errors = resolve_crossrefs(&mut db);
        let x = db.entries.iter().find(|e| e.key == "x").unwrap();
        assert!(errors.is_empty() && x.get("year") == Some("2020"));
    });
    t!(crossref_cycle_missing, {
        let mut db = bib("@misc{a, crossref={b}}\n@misc{b, crossref={a}}\n\
                          @misc{c, crossref={nope}}");
        let errors = resolve_crossrefs(&mut db);
        assert!(
            errors.iter().any(|e| e.message.contains("cycle"))
                && errors.iter().any(|e| e.message.contains("unknown"))
        );
    });
    t!(authors_forms, {
        let a = parse_authors("Smith, John and Jane Doe and others");
        let b = parse_authors("King, Jr., Martin Luther and {NASA}");
        assert!(
            a.et_al
                && a.authors[1].first == "Jane"
                && b.authors[0].first == "Martin Luther"
                && b.authors[1].last == "NASA"
        );
    });
    t!(doi_normalisation, {
        assert!(
            normalize_doi("https://doi.org/10.1000/XYZ-123.") == Some("10.1000/xyz-123".into())
                && normalize_doi("nope").is_none()
        );
    });
    t!(validation, {
        let e = entry("@article{a, author={Smith, J}, title={T}, year={c. 2020}}");
        let book = entry("@book{b, editor={Doe, J}, title={T}, publisher={P}, year={2000}}");
        assert!(
            validate_entry(&book).is_empty()
                && validate_entry(&e)
                    .iter()
                    .any(|x| x.message.contains("'journal'"))
        );
    });
    t!(dedupe, {
        let db = bib("@misc{a, title={Same!}, year={2020}, doi={10.1000/abc}}\n\
            @misc{b, title={other}, year={2021}, doi={https://doi.org/10.1000/ABC}}\n\
            @misc{c, title={same}, year={2020}}");
        let dups = find_duplicates(&db.entries);
        assert!(dups.contains(&(0, 1)) && dups.contains(&(0, 2)));
    });
    t!(sorting, {
        let mut db = bib("@misc{z, author={Zephyr, A}, year={2001}}\n\
            @misc{a, author={Alpha, B}, year={2005}}\n@misc{m, author={Alpha, B}, year={1999}}");
        sort_entries(&mut db.entries);
        let keys: Vec<String> = db.entries.iter().map(|e| e.key.clone()).collect();
        assert_eq!(keys, ["m", "a", "z"].map(String::from));
    });
    t!(serialize_roundtrip, {
        let db = bib("@article{a, title={Fish & Chips}, year={2020}}");
        let text = serialize_bibtex(&db.entries);
        assert!(
            text.contains("Fish \\& Chips")
                && bib(&text).entries[0].get("title") == Some("Fish & Chips")
        );
    });
    t!(citations, {
        let two = entry("@misc{a, author={Smith, J and Jones, A}, year={2020}}");
        let many = entry("@misc{a, author={Smith, J and Jones, A and Doe, B}, year={2021}}");
        assert!(
            cite_author_year(&two, false) == "(Smith & Jones, 2020)"
                && cite_author_year(&many, false) == "(Smith et al., 2021)"
        );
    });
    t!(log_syslog, {
        let r = first("Jan  2 15:04:05 host myapp[123]: ERROR disk full");
        assert!(r.source == "myapp" && r.level == Error && r.message == "disk full");
    });
    t!(log_rfc5424, {
        let r = first("<34>1 2026-01-02T15:04:05Z host app 42 ID47 [ex@1 k=\"v\"] hello");
        let out = log("<999>1 2026-01-02T15:04:05Z host app 42 - - hello");
        assert!(
            r.level == Fatal
                && r.message == "hello"
                && out.records[0].level == Unknown
                && !out.diagnostics.is_empty()
        );
    });
    t!(log_apache, {
        let mk = |s: u32| {
            format!(
                "1.1.1.1 - - [02/Jan/2006:15:04:05 +0000] \
            \"GET /x HTTP/1.1\" {s} 12 \"-\" \"-\""
            )
        };
        assert!(
            first(&mk(200)).message == "GET /x 200"
                && first(&mk(500)).level == Error
                && first(&mk(404)).level == Warn
        );
    });
    t!(log_logfmt, {
        let r = first("time=2026-01-02T15:04:05Z level=error msg=\"disk full\" code=500");
        assert!(r.level == Error && r.message == "disk full" && r.field("code") == Some("500"));
    });
    t!(log_json, {
        let r = first(
            "{\"level\":50,\"time\":1767366245,\"msg\":\"boom\",\
                        \"ctx\":{\"nested\":true}}",
        );
        assert!(
            r.level == Error
                && r.epoch_seconds == Some(1767366245)
                && r.field("ctx") == Some("<nested>")
                && first("{not json").level == Unknown
        );
    });
    t!(log_generic, {
        let r = first("2026-01-02 15:04:05 ERROR connection failed");
        assert!(
            r.level == Error
                && r.message == "connection failed"
                && parse_level("[WARNING]") == Warn
                && first("just words").message == "just words"
        );
    });
    t!(dates_offsets, {
        assert!(
            parse_iso8601_epoch("2026-02-30").is_none()
                && parse_iso8601_epoch("2024-02-29").is_some()
                && parse_iso8601_epoch("1970-01-01T00:00:00Z") == Some(0)
        );
    });
    t!(log_hostile, {
        let many = log(&"hello\n".repeat(MAX_LOG_LINES + 10));
        let long = log(&"é".repeat(MAX_LOG_LINE_BYTES));
        assert!(
            parse_log(&"x".repeat(MAX_INPUT_BYTES + 1), 2026).is_err()
                && many.records.len() == MAX_LOG_LINES
                && long.records.len() == 1
        );
    });
    t!(histograms, {
        let rs = vec![
            rec(Info, 0, "a", "x"),
            rec(Error, 30, "a", "y"),
            rec(Error, 90, "b", "z"),
        ];
        assert!(time_bucket_histogram(&rs, 60) == vec![(0, 2), (60, 1)]);
    });
    t!(fingerprinting, {
        let a = fingerprint_message(
            "User 123 at /var/log/app.log \
            id 550e8400-e29b-41d4-a716-446655440000",
        );
        let b = fingerprint_message(
            "user 999 at /tmp/x.txt \
            id 123e4567-e89b-12d3-a456-426614174000",
        );
        assert!(a == b && a.contains("<id>") && a.contains("<path>"));
    });
    t!(top_fingerprints_counts, {
        let rs = vec![
            rec(Error, 0, "a", "disk 1 full"),
            rec(Error, 1, "a", "disk 2 full"),
            rec(Info, 2, "a", "disk 3 full"),
        ];
        assert!(
            top_fingerprints(&rs, 1, false)[0].1 == 3 && top_fingerprints(&rs, 1, true)[0].1 == 2
        );
    });
    t!(burst_detection, {
        let mut rs: Vec<LogRecord> = (0..20).map(|i| rec(Error, i * 60, "a", "e")).collect();
        rs.extend((0..20).map(|_| rec(Error, 20 * 60 + 5, "a", "e")));
        let bursts = detect_bursts(&rs, 60, 2.0, 5);
        let flat: Vec<LogRecord> = (0..20).map(|i| rec(Error, i * 60, "a", "e")).collect();
        assert!(
            bursts.len() == 1
                && bursts[0].error_count == 20
                && detect_bursts(&flat, 60, 2.0, 5).is_empty()
        );
    });
    t!(filtering, {
        let rs = vec![
            rec(Info, 0, "db", "started"),
            rec(Error, 100, "db", "Disk full"),
            rec(Fatal, 200, "api", "disk gone"),
        ];
        assert!(
            filter_records(&rs, Some(Error), None, None, None).len() == 2
                && filter_records(&rs, None, None, None, Some("DISK")).len() == 2
        );
    });
    t!(summary_render, {
        let rs = vec![
            rec(Error, 100, "db", "disk 1 full"),
            rec(Error, 200, "db", "disk 2 full"),
            rec(Warn, 150, "api", "slow"),
        ];
        let text = render_summary(&rs);
        assert!(text.contains("3 records, 2 errors") && text.contains("2x disk <n> full"));
    });
    t!(mixed_format_log, {
        let out = log("Jan  2 15:04:05 host app: started\n\
            {\"level\":\"error\",\"msg\":\"boom\"}\nlevel=warn msg=careful\n\
            2026-01-02T15:04:07Z INFO done");
        assert!(out.records.len() == 4 && out.records[3].level == Info);
    });
    #[test]
    fn proof7_iso8601_multibyte_time_no_panic() {
        // rest[1..] assumed byte 1 was a char boundary.
        assert_eq!(parse_iso8601_epoch("2024-01-01Té+01:00"), None);
        assert_eq!(parse_iso8601_epoch("2024-01-01T🦀"), None);
        assert!(parse_iso8601_epoch("2024-01-01T01:00:00+01:00").is_some());
    }
    #[test]
    fn proof7b_burst_and_month_edges() {
        assert_eq!(month_from_name("nfe"), None);
        assert_eq!(month_from_name("arf"), None);
        assert_eq!(month_from_name("January"), Some(1));
        let rec = |epoch: i64| LogRecord {
            timestamp_raw: String::new(),
            epoch_seconds: Some(epoch),
            level: LogLevel::Error,
            source: String::new(),
            message: "boom".into(),
            fields: Vec::new(),
        };
        let records = vec![rec(i64::MAX), rec(i64::MAX), rec(i64::MAX - 1), rec(0)];
        let bursts = detect_bursts(&records, 1, 0.0, 1);
        for b in &bursts {
            assert!(b.end_epoch >= b.start_epoch || b.start_epoch == i64::MAX);
        }
    }
}
