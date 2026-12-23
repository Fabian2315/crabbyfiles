//! IMAP server-side search/sort/thread extensions: ESEARCH
//! (RFC 4731), ESORT (RFC 5267), SEARCHRES (RFC 5182), SORT and
//! THREAD (RFC 5256, DISPLAYFROM/DISPLAYTO RFC 5957), PARTIAL
//! paged SEARCH/FETCH (RFC 9394), and FUZZY search with
//! RELEVANCY scores (RFC 6203).
//!
//! Until now every search was plain `UID SEARCH`, which
//! transfers the full UID list even when the caller only needs
//! a count or the newest match, sorting/threading was
//! local-only, and a search result could not be saved
//! server-side as `$` for a follow-up FETCH/STORE/COPY/MOVE.
//! This module is the model/parser half; the wire commands
//! live on `ImapClient` in [`crate::protocol`]
//! (`esearch`, `sort_search`, `esort_search`, `thread_search`,
//! `fetch_headers_partial`, `fetch_saved_headers`,
//! `store_saved_flags`, `copy_saved`, `move_saved`), each
//! capability-gated by name so an
//! unadvertised extension is refused locally and nothing is
//! sent.
//!
//! Honest limits: protocol layer only — sync and the GUI still
//! use plain `UID SEARCH` plus local sort/thread (no paged or
//! fuzzy search surface in the GUI yet); no real-server proof
//! yet. Fuzzy matching itself is server-defined (RFC 6203):
//! this client only sends the FUZZY key and reads back the
//! RELEVANCY scores, it never approximates matches locally. Parsers are bounded and total:
//! hostile replies are refused by name, never panicked on and
//! never silently clamped.

use crate::protocol::{MailError, MailResult};

/// Bounds: a hostile server cannot grow memory through search
/// replies (the 64 KiB line cap in `protocol` is the outer
/// bound; these keep the parsed structures honest too).
pub const MAX_ESEARCH_RANGES: usize = 4_096;
pub const MAX_SORT_RESULTS: usize = 100_000;
pub const MAX_THREAD_NODES: usize = 100_000;
pub const MAX_IMAP_THREAD_DEPTH: usize = 64;
pub const MAX_SORT_KEYS: usize = 16;
/// Largest PARTIAL page (RFC 9394) this client will request:
/// a page is a window, not a mailbox dump, and the reply line
/// cap would refuse a bigger one anyway.
pub const MAX_PARTIAL_PAGE: u64 = 100_000;
/// Most RELEVANCY scores (RFC 6203) accepted in one reply.
pub const MAX_RELEVANCY_SCORES: usize = 100_000;
pub const MAX_CHARSET_BYTES: usize = 64;
/// IMAP nz-number is a 32-bit value (RFC 3501 section 9).
pub const MAX_IMAP_NUMBER: u64 = 4_294_967_295;

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}
fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}

/// A PARTIAL range (RFC 9394 section 3.1): positions in the
/// result list, counted either from the oldest result
/// (`1:500` is the first page) or from the newest (`-1:-100`
/// is the 100 most recent). Both endpoints are non-zero and
/// share a sign; `500:400` and `400:500` are the same range
/// and normalise to one value here, as do `-500:-400` and
/// `-400:-500`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartialRange {
    /// True when counted back from the newest result.
    from_end: bool,
    /// Nearer endpoint magnitude (`1` is the first/last
    /// result); always `<= far`.
    near: u64,
    /// Farther endpoint magnitude.
    far: u64,
}

impl PartialRange {
    /// Page counted from the oldest result, e.g. `1:500`.
    /// Endpoint order does not matter.
    pub fn from_start(a: u64, b: u64) -> MailResult<Self> {
        Self::new(false, a, b)
    }
    /// Page counted back from the newest result, given as
    /// magnitudes: `from_end(1, 100)` is the wire `-1:-100`.
    pub fn from_end(a: u64, b: u64) -> MailResult<Self> {
        Self::new(true, a, b)
    }
    fn new(from_end: bool, a: u64, b: u64) -> MailResult<Self> {
        if a == 0 || b == 0 || a > MAX_IMAP_NUMBER || b > MAX_IMAP_NUMBER {
            return invalid(format!(
                "PARTIAL range endpoints must be 1..={MAX_IMAP_NUMBER}, got {a}:{b}"
            ));
        }
        let range = Self {
            from_end,
            near: a.min(b),
            far: a.max(b),
        };
        if range.extent() > MAX_PARTIAL_PAGE {
            return invalid(format!(
                "PARTIAL page of {} exceeds the {MAX_PARTIAL_PAGE} request bound",
                range.extent()
            ));
        }
        Ok(range)
    }
    /// First page of `size` results from the oldest match.
    pub fn first_page(size: u64) -> MailResult<Self> {
        Self::from_start(1, size)
    }
    /// Newest `size` results (`-1:-size`).
    pub fn last_page(size: u64) -> MailResult<Self> {
        Self::from_end(1, size)
    }
    pub fn is_from_end(&self) -> bool {
        self.from_end
    }
    /// Endpoint magnitudes `(near, far)`; `near` is the end
    /// closest to the first (or, from-end, the last) result.
    pub fn endpoints(&self) -> (u64, u64) {
        (self.near, self.far)
    }
    /// How many result positions the range spans.
    pub fn extent(&self) -> u64 {
        self.far - self.near + 1
    }
    /// Wire form: `1:500` or `-1:-100`.
    pub fn wire(&self) -> String {
        if self.from_end {
            format!("-{}:-{}", self.near, self.far)
        } else {
            format!("{}:{}", self.near, self.far)
        }
    }
    /// The following page of the same size: older results for
    /// a from-start range, older still for a from-end range
    /// (magnitudes grow). `None` past the IMAP number bound.
    pub fn next_page(&self) -> Option<Self> {
        let extent = self.extent();
        let near = self.near.checked_add(extent)?;
        let far = self.far.checked_add(extent)?;
        Self::new(self.from_end, near, far).ok()
    }
    /// The preceding page of the same size (toward the first
    /// result, or toward the newest for a from-end range).
    /// `None` when this page already starts at position 1:
    /// pages never wrap or shrink silently.
    pub fn prev_page(&self) -> Option<Self> {
        let extent = self.extent();
        if self.near <= extent {
            return None;
        }
        Self::new(self.from_end, self.near - extent, self.far - extent).ok()
    }
}

/// Parse a wire PARTIAL range (`1:500`, `-1:-100`). Mixed
/// signs, zero, `*`, leading zeros, and pages past
/// [`MAX_PARTIAL_PAGE`] are refused by name.
pub fn parse_partial_range(text: &str) -> MailResult<PartialRange> {
    let (a, b) = text
        .split_once(':')
        .ok_or_else(|| MailError::Protocol(format!("bad PARTIAL range {text:?}")))?;
    let endpoint = |token: &str| -> MailResult<(bool, u64)> {
        let (negative, digits) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        Ok((negative, parse_number(digits, "PARTIAL range", false)?))
    };
    let (neg_a, a) = endpoint(a)?;
    let (neg_b, b) = endpoint(b)?;
    if neg_a != neg_b {
        return proto(format!(
            "PARTIAL range {text:?} mixes from-start and from-end endpoints"
        ));
    }
    PartialRange::new(neg_a, a, b).map_err(|e| match e {
        MailError::InvalidInput(msg) => MailError::Protocol(msg),
        other => other,
    })
}

/// One `PARTIAL (range results)` return data item
/// (RFC 9394): the echoed range plus the sequence-set of
/// that page, or `nil` when the whole range falls outside
/// the result list (the server's `NIL`, kept distinct from
/// a page that merely came back short at the end).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialResult {
    pub range: PartialRange,
    /// Page members as wire-order inclusive ranges (sort
    /// order for ESORT, mailbox order for SEARCH).
    pub results: Vec<(u64, u64)>,
    /// True when the server answered `NIL` (no results in
    /// the requested range at all).
    pub nil: bool,
}

impl PartialResult {
    /// Messages in this page, from the ranges unexpanded.
    pub fn count(&self) -> u64 {
        self.results.iter().map(|(lo, hi)| hi - lo + 1).sum()
    }
    /// Expand the page in wire order, refusing (`None`)
    /// rather than truncating past `cap`.
    pub fn expand(&self, cap: usize) -> Option<Vec<u64>> {
        if self.count() > cap as u64 {
            return None;
        }
        let mut out = Vec::with_capacity(self.count() as usize);
        for (lo, hi) in &self.results {
            out.extend(*lo..=*hi);
        }
        Some(out)
    }
    /// True when the page filled the whole requested range,
    /// so a following page may exist. A short or NIL page
    /// is the honest end-of-results signal.
    pub fn is_full(&self) -> bool {
        !self.nil && self.count() == self.range.extent()
    }
}

/// `RETURN (...)` options for ESEARCH/ESORT (RFC 4731
/// section 3.1, SAVE from RFC 5182 section 2.1). At least one
/// option must be set; an empty RETURN is refused locally
/// rather than sent for the server to BAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EsearchReturn {
    pub min: bool,
    pub max: bool,
    pub all: bool,
    pub count: bool,
    /// SEARCHRES: save the result as `$` server-side.
    pub save: bool,
    /// PARTIAL (RFC 9394): one page of the results instead
    /// of ALL. Mutually exclusive with `all` (a command must
    /// not carry both), refused locally in `wire`.
    pub partial: Option<PartialRange>,
    /// RELEVANCY (RFC 6203): per-result scores 1..=100.
    /// Only legal with a FUZZY search key; the client
    /// methods enforce that pairing before sending.
    pub relevancy: bool,
}

impl EsearchReturn {
    pub fn all_only() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }
    pub fn count_only() -> Self {
        Self {
            count: true,
            ..Self::default()
        }
    }
    pub fn is_empty(&self) -> bool {
        !self.min
            && !self.max
            && !self.all
            && !self.count
            && !self.save
            && self.partial.is_none()
            && !self.relevancy
    }
    /// One PARTIAL page and nothing else.
    pub fn partial_only(range: PartialRange) -> Self {
        Self {
            partial: Some(range),
            ..Self::default()
        }
    }
    /// Wire form, e.g. `RETURN (MIN MAX COUNT)`.
    pub fn wire(&self) -> MailResult<String> {
        if self.is_empty() {
            return invalid(
                "ESEARCH RETURN needs at least one of MIN/MAX/ALL/COUNT/SAVE/PARTIAL/RELEVANCY",
            );
        }
        if self.all && self.partial.is_some() {
            // RFC 9394 section 3.1: at most one of PARTIAL
            // and ALL in a single command.
            return invalid("ESEARCH RETURN must not combine ALL with PARTIAL");
        }
        let mut parts: Vec<String> = Vec::new();
        if self.min {
            parts.push("MIN".into());
        }
        if self.max {
            parts.push("MAX".into());
        }
        if self.all {
            parts.push("ALL".into());
        }
        if self.count {
            parts.push("COUNT".into());
        }
        if self.save {
            parts.push("SAVE".into());
        }
        if let Some(range) = self.partial {
            parts.push(format!("PARTIAL {}", range.wire()));
        }
        if self.relevancy {
            parts.push("RELEVANCY".into());
        }
        Ok(format!("RETURN ({})", parts.join(" ")))
    }
}

/// One parsed `* ESEARCH` reply. `all` keeps the wire order of
/// the sequence-set members as inclusive `(lo, hi)` ranges:
/// for plain ESEARCH servers compact it, for ESORT the order
/// is the sort order and must not be re-sorted or merged away.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EsearchResult {
    /// Search correlator tag, when the server echoed one.
    pub tag: Option<String>,
    /// True for the UID form, false for sequence numbers.
    pub uid: bool,
    pub min: Option<u64>,
    pub max: Option<u64>,
    pub count: Option<u64>,
    pub all: Vec<(u64, u64)>,
    /// PARTIAL page (RFC 9394), when requested and returned.
    pub partial: Option<PartialResult>,
    /// RELEVANCY scores (RFC 6203), one per returned result
    /// in the same order; `Some(vec![])` is the server's
    /// empty score list, distinct from not requested.
    pub relevancy: Option<Vec<u8>>,
    /// Return data this client does not model (name + value
    /// token), preserved verbatim instead of dropped.
    pub unknown: Vec<(String, String)>,
    /// Cross-field inconsistencies (COUNT vs ALL size, MIN/MAX
    /// outside ALL): reported, never silently reconciled.
    pub warnings: Vec<String>,
}

impl EsearchResult {
    /// Number of messages in `ALL`, computed from the ranges
    /// without expanding them. `None` when ALL was not
    /// returned (an empty result omits ALL entirely, which is
    /// indistinguishable here from "not requested" — COUNT is
    /// the honest empty signal).
    pub fn all_count(&self) -> Option<u64> {
        if self.all.is_empty() {
            return None;
        }
        let mut total: u64 = 0;
        for (lo, hi) in &self.all {
            total = total.checked_add(hi - lo + 1)?;
        }
        Some(total)
    }

    /// Expand `ALL` in wire order, refusing (returning `None`)
    /// rather than truncating when it exceeds `cap`.
    pub fn expand_all(&self, cap: usize) -> Option<Vec<u64>> {
        let total = self.all_count()?;
        if total > cap as u64 {
            return None;
        }
        let mut out = Vec::with_capacity(total as usize);
        for (lo, hi) in &self.all {
            out.extend(*lo..=*hi);
        }
        Some(out)
    }

    /// True only when the server positively reported zero
    /// matches (COUNT 0); absence of data is not emptiness.
    pub fn is_known_empty(&self) -> bool {
        self.count == Some(0)
    }
}

fn parse_number(token: &str, what: &str, allow_zero: bool) -> MailResult<u64> {
    let ok = !token.is_empty()
        && token.len() <= 10
        && token.bytes().all(|b| b.is_ascii_digit())
        && (token == "0" || !token.starts_with('0'));
    if !ok {
        return proto(format!("bad {what} number {token:?} in ESEARCH reply"));
    }
    let value: u64 = token
        .parse()
        .map_err(|_| MailError::Protocol(format!("bad {what} number {token:?}")))?;
    if value > MAX_IMAP_NUMBER || (!allow_zero && value == 0) {
        return proto(format!("{what} number {value} out of IMAP range"));
    }
    Ok(value)
}

/// Parse a sequence-set (`2,4:7,9`) into wire-order ranges.
/// `*` is refused: ESEARCH ALL names concrete messages, and a
/// star would be a guess about the mailbox size.
pub fn parse_esearch_all(set: &str) -> MailResult<Vec<(u64, u64)>> {
    if set.is_empty() || set.len() > 65_536 {
        return proto("empty or oversized ALL sequence-set in ESEARCH reply");
    }
    let mut out = Vec::new();
    for part in set.split(',') {
        if out.len() >= MAX_ESEARCH_RANGES {
            return proto("too many ranges in ESEARCH ALL");
        }
        match part.split_once(':') {
            Some((a, b)) => {
                let a = parse_number(a, "ALL range start", false)?;
                let b = parse_number(b, "ALL range end", false)?;
                // RFC 3501 sequence ranges may be written in
                // either order; normalise the pair, keep the
                // member's position in the list.
                out.push((a.min(b), a.max(b)));
            }
            None => {
                let n = parse_number(part, "ALL member", false)?;
                out.push((n, n));
            }
        }
    }
    Ok(out)
}

/// Split a reply line into whitespace tokens, keeping a
/// parenthesised group or quoted string as one token.
fn tokenize(line: &str) -> MailResult<Vec<String>> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'(' {
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    b'"' => {
                        i += 1;
                        while i < bytes.len() && bytes[i] != b'"' {
                            if bytes[i] == b'\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if depth != 0 {
                return proto("unbalanced parentheses in ESEARCH reply");
            }
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return proto("unterminated quoted string in ESEARCH reply");
            }
            i += 1;
        } else {
            while i < bytes.len() && bytes[i] != b' ' {
                i += 1;
            }
        }
        tokens.push(line[start..i].to_string());
        if tokens.len() > 512 {
            return proto("too many tokens in ESEARCH reply");
        }
    }
    Ok(tokens)
}

fn unquote(token: &str) -> MailResult<String> {
    let inner = token
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or_else(|| MailError::Protocol(format!("expected quoted string, got {token:?}")))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(escaped @ ('"' | '\\')) => out.push(escaped),
                _ => return proto("bad escape in quoted string in ESEARCH reply"),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Parse one untagged line as an ESEARCH reply; `Ok(None)`
/// for lines that are not `* ESEARCH`.
pub fn parse_esearch_line(line: &str) -> MailResult<Option<EsearchResult>> {
    let tokens = tokenize(line.trim_end())?;
    if tokens.len() < 2 || tokens[0] != "*" || !tokens[1].eq_ignore_ascii_case("ESEARCH") {
        return Ok(None);
    }
    let mut result = EsearchResult::default();
    let mut i = 2;
    // Optional search correlator: (TAG "a142")
    if i < tokens.len() && tokens[i].starts_with('(') {
        let group = tokenize(
            tokens[i]
                .strip_prefix('(')
                .and_then(|t| t.strip_suffix(')'))
                .ok_or_else(|| MailError::Protocol("bad ESEARCH correlator".into()))?,
        )?;
        if group.len() != 2 || !group[0].eq_ignore_ascii_case("TAG") {
            return proto(format!("unsupported ESEARCH correlator {:?}", tokens[i]));
        }
        result.tag = Some(unquote(&group[1])?);
        i += 1;
    }
    if i < tokens.len() && tokens[i].eq_ignore_ascii_case("UID") {
        result.uid = true;
        i += 1;
    }
    while i < tokens.len() {
        let name = tokens[i].to_ascii_uppercase();
        let value = tokens
            .get(i + 1)
            .ok_or_else(|| MailError::Protocol(format!("ESEARCH {name} without a value")))?;
        match name.as_str() {
            "MIN" => set_once(&mut result.min, parse_number(value, "MIN", false)?, "MIN")?,
            "MAX" => set_once(&mut result.max, parse_number(value, "MAX", false)?, "MAX")?,
            "COUNT" => set_once(
                &mut result.count,
                parse_number(value, "COUNT", true)?,
                "COUNT",
            )?,
            "ALL" => {
                if !result.all.is_empty() {
                    return proto("duplicate ALL in ESEARCH reply");
                }
                result.all = parse_esearch_all(value)?;
            }
            "PARTIAL" => {
                if result.partial.is_some() {
                    return proto("duplicate PARTIAL in ESEARCH reply");
                }
                result.partial = Some(parse_partial_data(value)?);
            }
            "RELEVANCY" => {
                if result.relevancy.is_some() {
                    return proto("duplicate RELEVANCY in ESEARCH reply");
                }
                result.relevancy = Some(parse_relevancy_scores(value)?);
            }
            _ => {
                if result.unknown.len() >= 32 {
                    return proto("too many unknown ESEARCH return data items");
                }
                result.unknown.push((name, value.clone()));
            }
        }
        i += 2;
    }
    // Cross-checks are warnings, not silent fixes: a server
    // that disagrees with itself is reported as-is.
    if let (Some(min), Some(max)) = (result.min, result.max) {
        if min > max {
            result
                .warnings
                .push(format!("ESEARCH MIN {min} is greater than MAX {max}"));
        }
    }
    if let (Some(count), Some(all)) = (result.count, result.all_count()) {
        if count != all {
            result.warnings.push(format!(
                "ESEARCH COUNT {count} disagrees with ALL size {all}"
            ));
        }
    }
    for (label, value) in [("MIN", result.min), ("MAX", result.max)] {
        if let Some(v) = value {
            if !result.all.is_empty() && !result.all.iter().any(|(lo, hi)| *lo <= v && v <= *hi) {
                result
                    .warnings
                    .push(format!("ESEARCH {label} {v} is not inside ALL"));
            }
        }
    }
    // MIN/MAX are the extremes of the result set, so when ALL
    // is present they must equal its smallest/largest member
    // (ESORT order does not change the extremes).
    if !result.all.is_empty() {
        let smallest = result.all.iter().map(|(lo, _)| *lo).min();
        let largest = result.all.iter().map(|(_, hi)| *hi).max();
        if let (Some(min), Some(smallest)) = (result.min, smallest) {
            if min != smallest {
                result.warnings.push(format!(
                    "ESEARCH MIN {min} is not the smallest ALL member {smallest}"
                ));
            }
        }
        if let (Some(max), Some(largest)) = (result.max, largest) {
            if max != largest {
                result.warnings.push(format!(
                    "ESEARCH MAX {max} is not the largest ALL member {largest}"
                ));
            }
        }
    }
    if let Some(partial) = &result.partial {
        if partial.count() > partial.range.extent() {
            result.warnings.push(format!(
                "ESEARCH PARTIAL page holds {} results for a {}-position range {}",
                partial.count(),
                partial.range.extent(),
                partial.range.wire()
            ));
        }
        if let Some(count) = result.count {
            if partial.count() > count {
                result.warnings.push(format!(
                    "ESEARCH PARTIAL page holds {} results but COUNT is {count}",
                    partial.count()
                ));
            }
        }
    }
    if let Some(scores) = &result.relevancy {
        // Scores pair with whichever result list came back:
        // ALL when present, else the PARTIAL page.
        let paired = result
            .all_count()
            .or_else(|| result.partial.as_ref().map(|p| p.count()));
        if let Some(paired) = paired {
            if scores.len() as u64 != paired {
                result.warnings.push(format!(
                    "ESEARCH RELEVANCY holds {} scores for {paired} results",
                    scores.len()
                ));
            }
        }
    }
    Ok(Some(result))
}

/// Parse the parenthesised PARTIAL return data:
/// `(1:500 2,4,6)` or `(24000:24500 NIL)` (RFC 9394).
fn parse_partial_data(value: &str) -> MailResult<PartialResult> {
    let inner = value
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| {
            MailError::Protocol(format!(
                "PARTIAL return data is not parenthesised: {value:?}"
            ))
        })?;
    let mut fields = inner.split_whitespace();
    let (Some(range), Some(results), None) = (fields.next(), fields.next(), fields.next()) else {
        return proto(format!(
            "PARTIAL return data needs exactly a range and a result set: {value:?}"
        ));
    };
    let range = parse_partial_range(range)?;
    if results.eq_ignore_ascii_case("NIL") {
        return Ok(PartialResult {
            range,
            results: Vec::new(),
            nil: true,
        });
    }
    Ok(PartialResult {
        range,
        results: parse_esearch_all(results)?,
        nil: false,
    })
}

/// Parse the RELEVANCY score list `(4 99 42)` (RFC 6203
/// section 7): scores are 1..=100, the list may be empty.
fn parse_relevancy_scores(value: &str) -> MailResult<Vec<u8>> {
    let inner = value
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| {
            MailError::Protocol(format!(
                "RELEVANCY return data is not a score list: {value:?}"
            ))
        })?;
    let mut out = Vec::new();
    for token in inner.split_whitespace() {
        if out.len() >= MAX_RELEVANCY_SCORES {
            return proto("too many RELEVANCY scores in ESEARCH reply");
        }
        let score = parse_number(token, "RELEVANCY score", false)?;
        if score > 100 {
            return proto(format!("RELEVANCY score {score} outside 1..=100"));
        }
        out.push(score as u8);
    }
    Ok(out)
}

fn set_once(slot: &mut Option<u64>, value: u64, name: &str) -> MailResult<()> {
    if slot.is_some() {
        return proto(format!("duplicate {name} in ESEARCH reply"));
    }
    *slot = Some(value);
    Ok(())
}

/// SORT keys (RFC 5256 section 2.2, RFC 5957 display keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
    DisplayFrom,
    DisplayTo,
    /// RFC 6203: highest fuzzy relevancy first. Only legal
    /// with a FUZZY search key; client methods enforce it.
    Relevancy,
}

impl SortKey {
    pub fn wire(&self) -> &'static str {
        match self {
            SortKey::Arrival => "ARRIVAL",
            SortKey::Cc => "CC",
            SortKey::Date => "DATE",
            SortKey::From => "FROM",
            SortKey::Size => "SIZE",
            SortKey::Subject => "SUBJECT",
            SortKey::To => "TO",
            SortKey::DisplayFrom => "DISPLAYFROM",
            SortKey::DisplayTo => "DISPLAYTO",
            SortKey::Relevancy => "RELEVANCY",
        }
    }
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_uppercase().as_str() {
            "ARRIVAL" => SortKey::Arrival,
            "CC" => SortKey::Cc,
            "DATE" => SortKey::Date,
            "FROM" => SortKey::From,
            "SIZE" => SortKey::Size,
            "SUBJECT" => SortKey::Subject,
            "TO" => SortKey::To,
            "DISPLAYFROM" => SortKey::DisplayFrom,
            "DISPLAYTO" => SortKey::DisplayTo,
            "RELEVANCY" => SortKey::Relevancy,
            _ => return None,
        })
    }
}

/// One sort criterion; `reverse` is the RFC 5256 REVERSE
/// prefix (reverses this key only, not the whole list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortCriterion {
    pub key: SortKey,
    pub reverse: bool,
}

impl SortCriterion {
    pub fn new(key: SortKey) -> Self {
        Self {
            key,
            reverse: false,
        }
    }
    pub fn reversed(key: SortKey) -> Self {
        Self { key, reverse: true }
    }
}

/// Wire form of a sort-key list, e.g. `(REVERSE DATE FROM)`.
/// Empty lists, duplicates (a key and its REVERSE form are
/// the same key), and oversized lists are refused locally.
pub fn sort_keys_wire(criteria: &[SortCriterion]) -> MailResult<String> {
    if criteria.is_empty() {
        return invalid("SORT needs at least one sort key");
    }
    if criteria.len() > MAX_SORT_KEYS {
        return invalid(format!("SORT accepts at most {MAX_SORT_KEYS} sort keys"));
    }
    for (i, a) in criteria.iter().enumerate() {
        if criteria[..i].iter().any(|b| b.key == a.key) {
            return invalid(format!("duplicate SORT key {}", a.key.wire()));
        }
    }
    let parts: Vec<String> = criteria
        .iter()
        .map(|c| {
            if c.reverse {
                format!("REVERSE {}", c.key.wire())
            } else {
                c.key.wire().to_string()
            }
        })
        .collect();
    Ok(format!("({})", parts.join(" ")))
}

/// Validate a SORT/THREAD charset argument. It is sent as a
/// bare atom, so anything outside the atom-safe set is
/// refused rather than quoted into a different grammar slot.
pub fn validate_search_charset(charset: &str) -> MailResult<()> {
    let ok = !charset.is_empty()
        && charset.len() <= MAX_CHARSET_BYTES
        && charset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'));
    if !ok {
        return invalid(format!("bad SORT/THREAD charset {charset:?}"));
    }
    Ok(())
}

/// Parse one untagged `* SORT n n n` line (RFC 5256). The
/// order is the sort order and is preserved exactly.
pub fn parse_sort_line(line: &str) -> MailResult<Option<Vec<u64>>> {
    let mut parts = line.trim_end().split_whitespace();
    if parts.next() != Some("*") {
        return Ok(None);
    }
    match parts.next() {
        Some(word) if word.eq_ignore_ascii_case("SORT") => {}
        _ => return Ok(None),
    }
    let mut out = Vec::new();
    for token in parts {
        if out.len() >= MAX_SORT_RESULTS {
            return proto("too many results in SORT reply");
        }
        out.push(parse_number(token, "SORT result", false)?);
    }
    Ok(Some(out))
}

/// THREAD algorithms (RFC 5256 section 3). The capability is
/// advertised per algorithm: `THREAD=REFERENCES` /
/// `THREAD=ORDEREDSUBJECT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadAlgorithm {
    References,
    OrderedSubject,
}

impl ThreadAlgorithm {
    pub fn wire(&self) -> &'static str {
        match self {
            ThreadAlgorithm::References => "REFERENCES",
            ThreadAlgorithm::OrderedSubject => "ORDEREDSUBJECT",
        }
    }
    pub fn capability(&self) -> &'static str {
        match self {
            ThreadAlgorithm::References => "THREAD=REFERENCES",
            ThreadAlgorithm::OrderedSubject => "THREAD=ORDEREDSUBJECT",
        }
    }
}

/// One node of a parsed THREAD tree. A `None` id is the
/// dummy root RFC 5256 uses when a thread's parent message
/// is missing from the mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadTreeNode {
    pub id: Option<u64>,
    pub children: Vec<ThreadTreeNode>,
}

impl ThreadTreeNode {
    /// All message ids in the tree, parents before children.
    pub fn flatten(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if let Some(id) = node.id {
                out.push(id);
            }
            for child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        out
    }
    pub fn node_count(&self) -> usize {
        1 + self.children.iter().map(|c| c.node_count()).sum::<usize>()
    }
}

/// Parse one untagged `* THREAD (2)(3 6 (4 23)(44 7 96))`
/// line (RFC 5256 section 3 example shape). Inside one
/// parenthesised member, a run of numbers is a parent chain
/// and nested members are branches off the last number; a
/// member with no leading number is a dummy root.
pub fn parse_thread_line(line: &str) -> MailResult<Option<Vec<ThreadTreeNode>>> {
    let line = line.trim_end();
    let Some(rest) = line.strip_prefix("* ") else {
        return Ok(None);
    };
    let Some(rest) = rest
        .get(..6)
        .filter(|w| w.eq_ignore_ascii_case("THREAD"))
        .map(|_| &rest[6..])
    else {
        return Ok(None);
    };
    if !rest.is_empty() && !rest.starts_with(' ') {
        return Ok(None);
    }
    let mut parser = ThreadParser {
        bytes: rest.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let mut roots = Vec::new();
    loop {
        parser.skip_spaces();
        if parser.pos >= parser.bytes.len() {
            break;
        }
        roots.push(parser.member(0)?);
        if roots.len() > MAX_THREAD_NODES {
            return proto("too many roots in THREAD reply");
        }
    }
    Ok(Some(roots))
}

struct ThreadParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl ThreadParser<'_> {
    fn skip_spaces(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b' ' {
            self.pos += 1;
        }
    }

    /// Parse one `(...)` member into a tree node.
    fn member(&mut self, depth: usize) -> MailResult<ThreadTreeNode> {
        if depth > MAX_IMAP_THREAD_DEPTH {
            return proto("THREAD reply nested too deeply");
        }
        if self.bytes.get(self.pos) != Some(&b'(') {
            return proto("THREAD member does not start with '('");
        }
        self.pos += 1;
        // Leading number chain: (3 6 ...) means 3 is the
        // parent of 6, and any nested members branch off 6.
        let mut chain: Vec<u64> = Vec::new();
        let mut branches: Vec<ThreadTreeNode> = Vec::new();
        loop {
            self.skip_spaces();
            match self.bytes.get(self.pos) {
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                Some(b'(') => {
                    branches.push(self.member(depth + 1)?);
                }
                Some(b) if b.is_ascii_digit() => {
                    if !branches.is_empty() {
                        return proto("THREAD number after a nested member");
                    }
                    let start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    let token = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| MailError::Protocol("bad THREAD number".into()))?;
                    chain.push(parse_number(token, "THREAD id", false)?);
                    self.nodes += 1;
                    if self.nodes > MAX_THREAD_NODES {
                        return proto("too many nodes in THREAD reply");
                    }
                }
                _ => return proto("unexpected character in THREAD reply"),
            }
        }
        if chain.is_empty() && branches.is_empty() {
            return proto("empty THREAD member ()");
        }
        // Fold the chain: last number carries the branches,
        // each earlier number wraps the next as its only child.
        let mut node = match chain.pop() {
            Some(id) => ThreadTreeNode {
                id: Some(id),
                children: branches,
            },
            None => ThreadTreeNode {
                id: None,
                children: branches,
            },
        };
        while let Some(id) = chain.pop() {
            node = ThreadTreeNode {
                id: Some(id),
                children: vec![node],
            };
        }
        Ok(node)
    }
}

/// The SEARCHRES saved-result reference is exactly `$`
/// (RFC 5182 section 2.2). Anything else — `$1`, `$$`, a UID
/// set smuggled through this path — is refused by name.
pub fn validate_saved_ref(reference: &str) -> MailResult<()> {
    if reference != "$" {
        return invalid(format!(
            "saved-result reference must be exactly \"$\", got {reference:?}"
        ));
    }
    Ok(())
}

/// Whether a capability list offers the named extension.
/// SORT/THREAD capability tokens carry parameters
/// (`THREAD=REFERENCES`); ESEARCH/ESORT/SEARCHRES are bare.
pub fn capabilities_offer_search(capabilities: &[String], capability: &str) -> bool {
    capabilities
        .iter()
        .any(|c| c.eq_ignore_ascii_case(capability))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esearch_return_wire_and_empty_refusal() {
        let opts = EsearchReturn {
            min: true,
            max: true,
            count: true,
            ..Default::default()
        };
        assert_eq!(opts.wire().unwrap(), "RETURN (MIN MAX COUNT)");
        assert!(EsearchReturn::default().wire().is_err());
        let save = EsearchReturn {
            save: true,
            ..Default::default()
        };
        assert_eq!(save.wire().unwrap(), "RETURN (SAVE)");
    }

    #[test]
    fn esearch_parse_rfc4731_examples() {
        // RFC 4731 section 4.1 shape.
        let r = parse_esearch_line("* ESEARCH (TAG \"a142\") UID COUNT 3")
            .unwrap()
            .unwrap();
        assert_eq!(r.tag.as_deref(), Some("a142"));
        assert!(r.uid);
        assert_eq!(r.count, Some(3));
        assert!(r.warnings.is_empty());

        let r =
            parse_esearch_line("* ESEARCH (TAG \"a143\") UID MIN 2 MAX 84 COUNT 3 ALL 2,84,882")
                .unwrap()
                .unwrap();
        assert_eq!(r.min, Some(2));
        assert_eq!(r.max, Some(84));
        // MAX is the largest UID only when ALL agrees; here
        // 882 > MAX 84, which the parser must flag, not hide.
        assert_eq!(r.warnings.len(), 1);
        assert_eq!(r.expand_all(10).unwrap(), vec![2, 84, 882]);

        let r = parse_esearch_line("* ESEARCH UID ALL 2:5,9 COUNT 5")
            .unwrap()
            .unwrap();
        assert_eq!(r.all_count(), Some(5));
        assert_eq!(r.expand_all(5).unwrap(), vec![2, 3, 4, 5, 9]);
        assert!(r.expand_all(4).is_none(), "cap refuses, never truncates");
        assert!(r.warnings.is_empty());

        // Empty result: COUNT 0, no ALL/MIN/MAX.
        let r = parse_esearch_line("* ESEARCH UID COUNT 0")
            .unwrap()
            .unwrap();
        assert!(r.is_known_empty());
        assert_eq!(r.all_count(), None);

        // Sequence-number form and unknown return data kept.
        let r = parse_esearch_line("* ESEARCH MIN 1 X-VENDOR 7")
            .unwrap()
            .unwrap();
        assert!(!r.uid);
        assert_eq!(r.unknown, vec![("X-VENDOR".into(), "7".into())]);

        assert!(parse_esearch_line("* SEARCH 1 2 3").unwrap().is_none());
        assert!(parse_esearch_line("* OK ready").unwrap().is_none());
    }

    #[test]
    fn esearch_parse_hostile_refused_by_name() {
        for line in [
            "* ESEARCH UID MIN 0",
            "* ESEARCH UID MIN 01",
            "* ESEARCH UID MIN 4294967296",
            "* ESEARCH UID COUNT -1",
            "* ESEARCH UID ALL 2,*",
            "* ESEARCH UID ALL 2,,3",
            "* ESEARCH UID ALL 2:0",
            "* ESEARCH UID MIN 2 MIN 3",
            "* ESEARCH UID ALL 1 ALL 2",
            "* ESEARCH (TAG a142) UID COUNT 1",
            "* ESEARCH (FOO \"x\") UID COUNT 1",
            "* ESEARCH UID MIN",
            "* ESEARCH (TAG \"a\" UID COUNT 1",
        ] {
            assert!(parse_esearch_line(line).is_err(), "must refuse {line:?}");
        }
        // Inconsistent but well-formed: warnings, not refusal.
        let r = parse_esearch_line("* ESEARCH UID MIN 9 MAX 2 COUNT 7 ALL 2,3")
            .unwrap()
            .unwrap();
        assert_eq!(r.warnings.len(), 5, "{:?}", r.warnings);
    }

    #[test]
    fn sort_keys_and_charset_validation() {
        let keys = [
            SortCriterion::reversed(SortKey::Date),
            SortCriterion::new(SortKey::From),
            SortCriterion::new(SortKey::DisplayTo),
        ];
        assert_eq!(
            sort_keys_wire(&keys).unwrap(),
            "(REVERSE DATE FROM DISPLAYTO)"
        );
        assert!(sort_keys_wire(&[]).is_err());
        let dup = [
            SortCriterion::new(SortKey::Date),
            SortCriterion::reversed(SortKey::Date),
        ];
        assert!(sort_keys_wire(&dup).is_err());
        assert_eq!(SortKey::parse("displayfrom"), Some(SortKey::DisplayFrom));
        assert_eq!(SortKey::parse("THREAD"), None);

        assert!(validate_search_charset("UTF-8").is_ok());
        assert!(validate_search_charset("iso-8859-1").is_ok());
        for bad in ["", "UTF 8", "UTF-8\r\nX", "\"UTF-8\"", "UTF/8"] {
            assert!(validate_search_charset(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sort_and_thread_parse() {
        assert_eq!(
            parse_sort_line("* SORT 5 3 9").unwrap(),
            Some(vec![5, 3, 9]),
            "sort order preserved"
        );
        assert_eq!(parse_sort_line("* SORT").unwrap(), Some(vec![]));
        assert!(parse_sort_line("* SEARCH 1").unwrap().is_none());
        assert!(parse_sort_line("* SORT 1 0").is_err());
        assert!(parse_sort_line("* SORT 1 x").is_err());

        // RFC 5256 example: (2)(3 6 (4 23)(44 7 96))
        let roots = parse_thread_line("* THREAD (2)(3 6 (4 23)(44 7 96))")
            .unwrap()
            .unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].flatten(), vec![2]);
        assert_eq!(roots[1].flatten(), vec![3, 6, 4, 23, 44, 7, 96]);
        assert_eq!(roots[1].children[0].id, Some(6));
        assert_eq!(roots[1].children[0].children.len(), 2);

        // Dummy root for a missing parent.
        let roots = parse_thread_line("* THREAD ((4)(5))").unwrap().unwrap();
        assert_eq!(roots[0].id, None);
        assert_eq!(roots[0].flatten(), vec![4, 5]);

        assert_eq!(parse_thread_line("* THREAD").unwrap(), Some(vec![]));
        assert!(parse_thread_line("* THREADS (1)").unwrap().is_none());
        for line in [
            "* THREAD ()",
            "* THREAD (1",
            "* THREAD 1",
            "* THREAD (1 (2) 3)",
            "* THREAD (0)",
            "* THREAD (1))",
        ] {
            assert!(parse_thread_line(line).is_err(), "must refuse {line:?}");
        }
        let deep = format!("* THREAD {}1{}", "(".repeat(80), ")".repeat(80));
        assert!(parse_thread_line(&deep).is_err(), "depth bound");
    }

    #[test]
    fn saved_ref_and_capabilities() {
        assert!(validate_saved_ref("$").is_ok());
        for bad in ["", "$1", "$$", "1:*", "$ "] {
            assert!(validate_saved_ref(bad).is_err(), "{bad:?}");
        }
        let caps = vec![
            "IMAP4rev1".into(),
            "ESEARCH".into(),
            "THREAD=REFERENCES".into(),
        ];
        assert!(capabilities_offer_search(&caps, "ESEARCH"));
        assert!(capabilities_offer_search(&caps, "thread=references"));
        assert!(!capabilities_offer_search(&caps, "ESORT"));
        assert!(!capabilities_offer_search(&caps, "THREAD"));
    }

    #[test]
    fn partial_range_model_and_pages() {
        let first = PartialRange::first_page(500).unwrap();
        assert_eq!(first.wire(), "1:500");
        assert_eq!(first.extent(), 500);
        assert!(!first.is_from_end());
        assert_eq!(first.next_page().unwrap().wire(), "501:1000");
        assert_eq!(first.prev_page(), None, "no page before the first");
        let second = first.next_page().unwrap();
        assert_eq!(second.prev_page(), Some(first));

        // Endpoint order normalises, both directions (RFC 9394).
        assert_eq!(
            PartialRange::from_start(500, 400).unwrap(),
            PartialRange::from_start(400, 500).unwrap()
        );
        let last = PartialRange::last_page(100).unwrap();
        assert_eq!(last.wire(), "-1:-100");
        assert!(last.is_from_end());
        assert_eq!(last.endpoints(), (1, 100));
        // Next page from the end walks to older results.
        assert_eq!(last.next_page().unwrap().wire(), "-101:-200");
        assert_eq!(last.prev_page(), None);
        assert_eq!(last.next_page().unwrap().prev_page(), Some(last));

        assert_eq!(parse_partial_range("1:500").unwrap(), first);
        assert_eq!(parse_partial_range("-100:-1").unwrap(), last);
        assert_eq!(
            parse_partial_range("4294967295:4294967295")
                .unwrap()
                .extent(),
            1
        );
        for bad in [
            "0:5",
            "1:0",
            "-0:-5",
            "1:-5",
            "-1:5",
            "1:*",
            "01:5",
            "1:4294967296",
            "1",
            "1:2:3",
            ":5",
            "1:",
            "-:5",
            "1:100001",
            " 1:5",
            "1:5 ",
            "+1:5",
        ] {
            assert!(parse_partial_range(bad).is_err(), "must refuse {bad:?}");
        }
        assert!(PartialRange::first_page(0).is_err());
        assert!(PartialRange::last_page(MAX_PARTIAL_PAGE + 1).is_err());
        // Page arithmetic stops at the IMAP number bound.
        let edge = PartialRange::from_start(MAX_IMAP_NUMBER - 9, MAX_IMAP_NUMBER).unwrap();
        assert_eq!(edge.next_page(), None);
    }

    #[test]
    fn partial_and_relevancy_return_wire_and_parse() {
        let opts = EsearchReturn {
            count: true,
            partial: Some(PartialRange::last_page(100).unwrap()),
            relevancy: true,
            ..Default::default()
        };
        assert_eq!(
            opts.wire().unwrap(),
            "RETURN (COUNT PARTIAL -1:-100 RELEVANCY)"
        );
        assert!(!opts.is_empty());
        let both = EsearchReturn {
            all: true,
            partial: Some(PartialRange::first_page(10).unwrap()),
            ..Default::default()
        };
        assert!(both.wire().is_err(), "ALL + PARTIAL refused (RFC 9394)");

        // RFC 9394 shapes: full page, short page, NIL page.
        let r = parse_esearch_line("* ESEARCH (TAG \"a01\") UID PARTIAL (-1:-100 900:999)")
            .unwrap()
            .unwrap();
        let page = r.partial.as_ref().unwrap();
        assert_eq!(page.range, PartialRange::last_page(100).unwrap());
        assert_eq!(page.count(), 100);
        assert!(page.is_full());
        assert!(!page.nil);
        assert_eq!(page.expand(100).unwrap()[0], 900);
        assert!(page.expand(99).is_none(), "cap refuses, never truncates");
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);

        let r = parse_esearch_line("* ESEARCH UID COUNT 23764 PARTIAL (23500:24000 1,2,3)")
            .unwrap()
            .unwrap();
        assert!(!r.partial.as_ref().unwrap().is_full(), "short page = end");

        let r = parse_esearch_line("* ESEARCH UID PARTIAL (24000:24500 NIL)")
            .unwrap()
            .unwrap();
        let page = r.partial.as_ref().unwrap();
        assert!(page.nil && page.count() == 0 && !page.is_full());

        // RFC 6203 example: scores pair with ALL in order.
        let r = parse_esearch_line("* ESEARCH (TAG \"B1\") ALL 1,5,10 RELEVANCY (4 99 42)")
            .unwrap()
            .unwrap();
        assert_eq!(r.relevancy, Some(vec![4, 99, 42]));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        // ESORT partial + relevancy pairing.
        let r = parse_esearch_line("* ESEARCH PARTIAL (1:3 42,9,34) RELEVANCY (99 42 4)")
            .unwrap()
            .unwrap();
        assert_eq!(
            r.partial.as_ref().unwrap().expand(3).unwrap(),
            vec![42, 9, 34]
        );
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        // Empty score list is Some(empty), not absent.
        let r = parse_esearch_line("* ESEARCH UID COUNT 0 RELEVANCY ()")
            .unwrap()
            .unwrap();
        assert_eq!(r.relevancy, Some(vec![]));

        // Inconsistent but well-formed: warnings, not refusal.
        let r = parse_esearch_line("* ESEARCH UID COUNT 2 PARTIAL (1:2 5,6,7) RELEVANCY (10)")
            .unwrap()
            .unwrap();
        assert_eq!(r.warnings.len(), 3, "{:?}", r.warnings);

        for line in [
            "* ESEARCH UID PARTIAL 1:5",
            "* ESEARCH UID PARTIAL (1:5)",
            "* ESEARCH UID PARTIAL (1:5 NIL NIL)",
            "* ESEARCH UID PARTIAL (0:5 1,2)",
            "* ESEARCH UID PARTIAL (1:-5 1,2)",
            "* ESEARCH UID PARTIAL (1:5 2,*)",
            "* ESEARCH UID PARTIAL (1:5 1) PARTIAL (6:9 2)",
            "* ESEARCH UID RELEVANCY 99",
            "* ESEARCH UID RELEVANCY (0)",
            "* ESEARCH UID RELEVANCY (101)",
            "* ESEARCH UID RELEVANCY (099)",
            "* ESEARCH UID RELEVANCY (99 x)",
            "* ESEARCH UID RELEVANCY (99) RELEVANCY (42)",
        ] {
            assert!(parse_esearch_line(line).is_err(), "must refuse {line:?}");
        }
        assert_eq!(SortKey::parse("relevancy"), Some(SortKey::Relevancy));
        assert_eq!(SortKey::Relevancy.wire(), "RELEVANCY");
    }

    #[test]
    fn parsers_never_panic_on_prefixes_and_mutations() {
        let samples = [
            "* ESEARCH (TAG \"a142\") UID MIN 2 MAX 84 COUNT 3 ALL 2,84,882",
            "* ESEARCH UID PARTIAL (-1:-100 900:999) RELEVANCY (4 99 42)",
            "* SORT 5 3 9 12",
            "* THREAD (2)(3 6 (4 23)(44 7 96))",
        ];
        for sample in samples {
            for end in 0..=sample.len() {
                if !sample.is_char_boundary(end) {
                    continue;
                }
                let prefix = &sample[..end];
                let _ = parse_esearch_line(prefix);
                let _ = parse_sort_line(prefix);
                let _ = parse_thread_line(prefix);
            }
            let mut bytes = sample.as_bytes().to_vec();
            for i in 0..bytes.len() {
                let original = bytes[i];
                for replacement in [b'(', b')', b'"', b'\\', b'0', b',', b':', b' '] {
                    bytes[i] = replacement;
                    if let Ok(mutated) = std::str::from_utf8(&bytes) {
                        let _ = parse_esearch_line(mutated);
                        let _ = parse_sort_line(mutated);
                        let _ = parse_thread_line(mutated);
                    }
                }
                bytes[i] = original;
            }
        }
    }
}
