//! Crabby Agent Host view model: the pure, testable half of the
//! GUI approval window.
//!
//! The security rule this module exists for: everything an agent
//! controls (plan text, arguments, labels) is rendered as data,
//! never as UI structure. Control characters, ANSI escapes and
//! bidi/zero-width controls are shown as visible escapes so a
//! request cannot forge extra prompt lines, hide its real
//! arguments, or reorder what the human reads. Oversized
//! arguments are truncated *and labelled as truncated* with the
//! exact byte count, so nobody approves what they cannot see
//! without knowing it.

use crabby_agent::host::ApprovalRequest;
use crabby_agent::Json;

/// Largest arguments rendering shown in full in the window.
/// Matches the terminal approver limit in `crabby-agent`.
pub const ARGUMENTS_DISPLAY_LIMIT: usize = 16 * 1024;

/// Largest arguments rendering the approval panel can show
/// *entirely* at once (conservative for the smallest window).
/// Approval is refused beyond this: a human must never approve
/// exact arguments they cannot fully inspect, and the panel
/// has no argument scrolling/paging yet. Deny stays available;
/// oversized requests need a host policy decision or smaller
/// arguments (e.g. store.install's artifact hex — its plan
/// names the signed entry hash, but the raw argument still
/// cannot be eyeballed here).
pub const ARGUMENTS_APPROVABLE_LIMIT: usize = 1200;

/// Escape agent-influenced text for display: newlines, tabs and
/// other controls become visible `\n`-style escapes; bidi and
/// zero-width controls become `\u{...}`. Printable text passes
/// through unchanged.
pub fn sanitize_display(text: &str) -> String {
    sanitize_display_bounded(text, usize::MAX).0
}

/// Characters that must never reach the approval window raw:
/// controls, line/paragraph separators (forge extra prompt
/// lines), bidi embeddings/overrides/isolates and marks (reorder
/// what the human reads), zero-width and word-joiner formats
/// (hide text), interlinear annotation anchors, soft hyphen,
/// Hangul/Khmer fillers (invisible padding), Ogham space mark
/// (blank), Egyptian hieroglyph format controls, unassigned
/// specials, noncharacters (including every plane's
/// `*FFFE`/`*FFFF`), and the object replacement character.
fn is_display_forgery(c: char) -> bool {
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00a0}'
                | '\u{1680}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{180b}'..='\u{180f}'
                | '\u{2000}'..='\u{200a}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3000}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{fffc}'
        )
}

/// Sanitize with an output budget: at most `max_chars` source
/// characters are rendered; anything beyond is cut and labelled
/// with the exact total, and the second return value flags the
/// cut so approval can be refused for unseen text. Output is
/// bounded by the budget; counting the exact total is one linear
/// pass over text the host already holds (request fields are
/// JSON-frame-capped before they reach here).
pub fn sanitize_display_bounded(text: &str, max_chars: usize) -> (String, bool) {
    let total_chars = text.chars().count();
    let truncated = total_chars > max_chars;
    let mut out = String::new();
    for c in text.chars().take(max_chars) {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{1b}' => out.push_str("\\e"),
            c if is_display_forgery(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    if truncated {
        out.push_str(&format!(
            "... [TRUNCATED: {total_chars} chars total; deny if you cannot verify the rest]"
        ));
    }
    (out, truncated)
}

/// The exact arguments rendering for one request: compact JSON,
/// sanitized, truncated with an explicit label past the limit.
pub fn arguments_display(arguments: &Json) -> (String, bool) {
    let raw = arguments.to_string_compact();
    let total = raw.len();
    if total <= ARGUMENTS_DISPLAY_LIMIT {
        return (sanitize_display(&raw), false);
    }
    let mut cut = ARGUMENTS_DISPLAY_LIMIT;
    while !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    (
        format!(
            "{}... [TRUNCATED: {total} bytes total, showing first {cut}; deny if you cannot verify the rest]",
            sanitize_display(&raw[..cut])
        ),
        true,
    )
}

/// `BufRead` wrapper bounding one MCP frame (line) length. The
/// stdio server reads with `read_line`, which otherwise buffers
/// an unbounded hostile line before JSON size caps apply; this
/// reader errors once a line exceeds `max_line_bytes` without a
/// newline, ending the session fail-closed instead of growing
/// memory. Legitimate frames at or under the cap pass through
/// byte-identical.
pub struct BoundedLineReader<R> {
    inner: R,
    max_line_bytes: usize,
    since_newline: usize,
    handed_len: usize,
}

impl<R> BoundedLineReader<R> {
    pub fn new(inner: R, max_line_bytes: usize) -> Self {
        Self {
            inner,
            max_line_bytes: max_line_bytes.max(1),
            since_newline: 0,
            handed_len: 0,
        }
    }
}

impl<R: std::io::BufRead> std::io::Read for BoundedLineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        use std::io::BufRead as _;
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: std::io::BufRead> std::io::BufRead for BoundedLineReader<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let remaining = self.max_line_bytes.saturating_sub(self.since_newline);
        let buf = self.inner.fill_buf()?;
        if buf.is_empty() {
            self.handed_len = 0;
            return Ok(buf);
        }
        if remaining == 0 {
            if buf[0] == b'\n' {
                // Line of exactly the cap, properly terminated.
                self.handed_len = 1;
                return Ok(&buf[..1]);
            }
            // Budget spent and the line still has not ended.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MCP frame exceeds maximum line length",
            ));
        }
        // Never hand out bytes past a newline within the budget
        // boundary confusion: cap the slice at the budget, and
        // if the budget ends mid-line the next fill errors.
        let cap = remaining.min(buf.len());
        self.handed_len = cap;
        Ok(&buf[..cap])
    }

    fn consume(&mut self, amt: usize) {
        // Clamp to what fill_buf actually handed out; a caller
        // consuming without fill_buf must not make us refill
        // (blocking) or discard freshly read bytes.
        let amt = amt.min(self.handed_len);
        self.handed_len = 0;
        if amt == 0 {
            return;
        }
        if let Ok(buf) = self.inner.fill_buf() {
            let consumed = &buf[..amt.min(buf.len())];
            match consumed.iter().rposition(|b| *b == b'\n') {
                Some(pos) => self.since_newline = consumed.len() - pos - 1,
                None => self.since_newline = self.since_newline.saturating_add(consumed.len()),
            }
        }
        self.inner.consume(amt);
    }
}

/// Did the rendered lines show every non-whitespace character
/// of `original`, in order? Wrapping drops/keeps spaces freely,
/// so spaces are ignored; an ellipsized or line-capped rendering
/// loses characters and fails. The approval window uses this
/// with the actual drawn lines, so a resized-small window
/// cannot offer Approve for text that is not on screen even
/// when the text is inside the static approvable budgets.
pub fn fully_shown(original: &str, shown_lines: &[String]) -> bool {
    // Exact reconstruction: lines joined with "" (hard break)
    // or one space (wrap point) must reproduce the original
    // byte-for-byte. Ignoring whitespace entirely would vouch
    // for a rendering that collapsed spaces inside a JSON
    // string value ("a  b" shown as "a b").
    if shown_lines.is_empty() {
        return original.is_empty();
    }
    // An empty drawn line is not a wrap point: it must not
    // vouch for a dropped leading space (`" copy"` shown as
    // `["", "copy"]`).
    if !original.is_empty() && shown_lines.iter().any(|line| line.is_empty()) {
        return false;
    }
    // Set of byte offsets in `original` reachable after each line.
    let mut reachable = vec![0usize];
    for (idx, line) in shown_lines.iter().enumerate() {
        let mut next = Vec::new();
        for pos in reachable {
            let starts: &[usize] = if idx == 0 {
                &[pos]
            } else if original[pos..].starts_with(' ') {
                &[pos, pos + 1]
            } else {
                &[pos]
            };
            for &start in starts {
                if original[start..].starts_with(line.as_str()) {
                    next.push(start + line.len());
                }
            }
        }
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return false;
        }
        reachable = next;
    }
    reachable.contains(&original.len())
}

/// Fully-visible budgets for the detail panel: description and
/// plan render at most 3 wrapped lines each, actor/action one
/// fitted line. Text beyond these budgets is not fully seen, so
/// approval is refused rather than offered on a partial view.
pub const DESCRIPTION_APPROVABLE_LIMIT: usize = 360;
pub const PLAN_APPROVABLE_LIMIT: usize = 360;
pub const ACTOR_APPROVABLE_LIMIT: usize = 64;
pub const ACTION_APPROVABLE_LIMIT: usize = 96;
/// Hard display caps (labelled truncation) per field.
pub const FIELD_DISPLAY_LIMIT: usize = 2_048;

/// The host's plan binding is a SHA-256 hex digest
/// (`crabby-agent` `plan_hash`): exactly 64 hex chars. Anything
/// shorter/other is malformed and blocks approval, since the
/// human cannot eyeball a binding that is not the real digest.
pub const PLAN_HASH_HEX_LEN: usize = 64;

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn plan_hash_well_formed(hash: &str) -> bool {
    // Canonical form only: `sha256::to_hex` emits lowercase, so
    // an uppercase digest is not the binding the host issued.
    // All-zero is the unhashed/default digest: it binds the
    // approval to no plan and must not read as a real binding.
    hash.len() == PLAN_HASH_HEX_LEN && is_lower_hex(hash) && hash.bytes().any(|b| b != b'0')
}

/// Structural JSON validation for the arguments rendering: a
/// manually built view must not be approvable carrying text
/// that merely starts/ends like JSON (`{"a":"unterminated}`,
/// trailing commas, duplicate keys an executor would resolve
/// last-wins, non-canonical numerics compact rendering never
/// emits). One deliberate extension: the sanitized display
/// escapes format characters as `\\u{202e}` inside strings,
/// which is not re-parseable JSON, so that escape form is
/// accepted inside string literals, only for the format
/// characters the sanitizer escapes that way, and only in the
/// exact byte spelling it emits (`\\u{202e}`, lowercase, no
/// leading zeros). Likewise `\\u00xx` is accepted only for a
/// control with no short escape, in the compact renderer's
/// lowercase spelling; printable, short-form, slash, and
/// surrogate-pair spellings are never emitted. Duplicate object
/// keys are compared after escape decoding, so an escaped
/// spelling of an earlier key still collides. Numeric literals
/// must be in the range the host parser names faithfully.
fn arguments_json_well_formed(text: &str) -> bool {
    // Compact rendering has no outer padding; trim-repaired
    // arguments are not the rendering the host produced.
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return false;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    let ok = parse_json_container(&chars, &mut pos, 0);
    ok && pos == chars.len()
}

fn skip_json_ws(chars: &[char], pos: &mut usize) {
    while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\n' | '\r') {
        *pos += 1;
    }
}

fn parse_json_container(chars: &[char], pos: &mut usize, depth: usize) -> bool {
    if depth > 64 || *pos >= chars.len() {
        return false;
    }
    match chars[*pos] {
        '{' => {
            *pos += 1;
            skip_json_ws(chars, pos);
            if *pos < chars.len() && chars[*pos] == '}' {
                *pos += 1;
                return true;
            }
            let mut keys: Vec<Vec<u32>> = Vec::new();
            loop {
                skip_json_ws(chars, pos);
                let Some(key) = parse_json_string(chars, pos) else {
                    return false;
                };
                if keys.contains(&key) {
                    return false;
                }
                keys.push(key);
                skip_json_ws(chars, pos);
                if *pos >= chars.len() || chars[*pos] != ':' {
                    return false;
                }
                *pos += 1;
                if !parse_json_value(chars, pos, depth + 1) {
                    return false;
                }
                skip_json_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some('}') => {
                        *pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        '[' => {
            *pos += 1;
            skip_json_ws(chars, pos);
            if *pos < chars.len() && chars[*pos] == ']' {
                *pos += 1;
                return true;
            }
            loop {
                if !parse_json_value(chars, pos, depth + 1) {
                    return false;
                }
                skip_json_ws(chars, pos);
                match chars.get(*pos) {
                    Some(',') => *pos += 1,
                    Some(']') => {
                        *pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        _ => false,
    }
}

fn parse_json_value(chars: &[char], pos: &mut usize, depth: usize) -> bool {
    skip_json_ws(chars, pos);
    match chars.get(*pos) {
        Some('{') | Some('[') => parse_json_container(chars, pos, depth),
        Some('"') => parse_json_string(chars, pos).is_some(),
        Some('t') => parse_json_literal(chars, pos, "true"),
        Some('f') => parse_json_literal(chars, pos, "false"),
        Some('n') => parse_json_literal(chars, pos, "null"),
        Some('-') | Some('0'..='9') => parse_json_number(chars, pos),
        _ => false,
    }
}

fn parse_json_literal(chars: &[char], pos: &mut usize, literal: &str) -> bool {
    if chars[*pos..].starts_with(&literal.chars().collect::<Vec<_>>()) {
        *pos += literal.len();
        true
    } else {
        false
    }
}

fn parse_json_number(chars: &[char], pos: &mut usize) -> bool {
    let start = *pos;
    if chars.get(*pos) == Some(&'-') {
        *pos += 1;
    }
    // Canonical integer part: `0` alone or non-zero-led digits;
    // `01`, `+1`, `.5` are not compact-JSON numerics.
    match chars.get(*pos) {
        Some('0') => *pos += 1,
        Some('1'..='9') => {
            while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
                *pos += 1;
            }
        }
        _ => return false,
    }
    let mut integer_form = true;
    if chars.get(*pos) == Some(&'.') {
        integer_form = false;
        *pos += 1;
        if !chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
            return false;
        }
        while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
            *pos += 1;
        }
    }
    if matches!(chars.get(*pos), Some('e') | Some('E')) {
        integer_form = false;
        *pos += 1;
        if matches!(chars.get(*pos), Some('+') | Some('-')) {
            *pos += 1;
        }
        if !chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
            return false;
        }
        while chars.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
            *pos += 1;
        }
    }
    json_number_in_host_range(&chars[start..*pos], integer_form)
}

/// The host JSON parser (`crabby-agent`) stores numbers as f64
/// and refuses literals it cannot name faithfully: overflow to
/// non-finite, nonzero mantissas underflowing to zero or a
/// subnormal, integer literals beyond exact f64 range, and
/// non-integer spellings that round to a neighbouring integer
/// at/above 2^53. An approvable rendering must not carry a
/// number the executor would refuse or read as a different
/// value than the human approved, so mirror those refusals.
fn json_number_in_host_range(literal: &[char], integer_form: bool) -> bool {
    let text: String = literal.iter().collect();
    if integer_form {
        let digits = text.strip_prefix('-').unwrap_or(&text);
        if digits.len() > 16 || (digits.len() == 16 && digits > "9007199254740992") {
            return false;
        }
    }
    let Ok(n) = text.parse::<f64>() else {
        return false;
    };
    if !n.is_finite() || (n != 0.0 && n.abs() < f64::MIN_POSITIVE) {
        return false;
    }
    if n == 0.0 {
        // `0e999` is exactly zero; a nonzero mantissa that
        // underflowed to zero is not the value written.
        let mantissa = text.split(['e', 'E']).next().unwrap_or(&text);
        if mantissa.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
            return false;
        }
    }
    if n.abs() >= 9_007_199_254_740_992.0 && n.abs() < 1e17 {
        // Refuse unless the literal denotes exactly the f64
        // value (`9007199254740993.0` rounds to ...992).
        // Scientific magnitudes like 1e30 are approximate by
        // convention and exempt, as in the host parser.
        let exact = format!("{:.0}", n.abs());
        let body = text.strip_prefix('-').unwrap_or(&text);
        let (mantissa, exp) = match body.split_once(['e', 'E']) {
            Some((m, e)) => (m, e.parse::<i64>().unwrap_or(0)),
            None => (body, 0),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) => (i, f),
            None => (mantissa, ""),
        };
        let digits = format!("{int_part}{frac_part}");
        let digits = digits.trim_start_matches('0');
        let shift = exp - frac_part.len() as i64;
        let literal = if digits.is_empty() {
            "0".to_string()
        } else if shift >= 0 {
            format!("{digits}{}", "0".repeat(shift as usize))
        } else {
            let cut = digits.len() as i64 + shift;
            if cut <= 0 {
                String::new()
            } else {
                let (head, tail) = digits.split_at(cut as usize);
                if tail.bytes().all(|b| b == b'0') {
                    head.to_string()
                } else {
                    String::new()
                }
            }
        };
        if literal != exact {
            return false;
        }
    }
    true
}

/// Parse one string literal, returning its decoded code points
/// (for duplicate-key comparison) or `None` if malformed.
fn parse_json_string(chars: &[char], pos: &mut usize) -> Option<Vec<u32>> {
    if chars.get(*pos) != Some(&'"') {
        return None;
    }
    *pos += 1;
    let mut decoded = Vec::new();
    loop {
        let c = *chars.get(*pos)?;
        *pos += 1;
        match c {
            '"' => return Some(decoded),
            '\\' => {
                let esc = *chars.get(*pos)?;
                *pos += 1;
                match esc {
                    '"' => decoded.push('"' as u32),
                    '\\' => decoded.push('\\' as u32),
                    'b' => decoded.push(0x08),
                    'f' => decoded.push(0x0c),
                    'n' => decoded.push('\n' as u32),
                    'r' => decoded.push('\r' as u32),
                    't' => decoded.push('\t' as u32),
                    'u' => {
                        if chars.get(*pos) == Some(&'{') {
                            // Sanitized-display escape `\u{202e}`.
                            *pos += 1;
                            let start = *pos;
                            let mut value: u32 = 0;
                            while chars.get(*pos).is_some_and(|c| c.is_ascii_hexdigit()) {
                                value = value
                                    .checked_mul(16)?
                                    .checked_add(chars[*pos].to_digit(16)?)?;
                                *pos += 1;
                            }
                            // Only the escape the sanitizer
                            // itself emits: a display-forgery
                            // character. A brace-escaped ordinary
                            // letter or surrogate half is not a
                            // host rendering and must not evade
                            // duplicate-key equivalence.
                            // Byte-canonical: exactly the
                            // `{:x}` spelling the sanitizer
                            // emits, no leading zeros or
                            // uppercase hex.
                            let spelling: String = chars[start..*pos].iter().collect();
                            if *pos == start
                                || *pos - start > 6
                                || chars.get(*pos) != Some(&'}')
                                || spelling != format!("{value:x}")
                                || !char::from_u32(value).is_some_and(is_display_forgery)
                            {
                                return None;
                            }
                            *pos += 1;
                            decoded.push(value);
                        } else {
                            // Byte-canonical: compact rendering
                            // emits `\\u00xx` only for a control
                            // with no short escape, lowercase.
                            // Printable characters, short-form
                            // controls, format characters (brace
                            // escape above), and surrogate halves
                            // are never spelled this way.
                            let start = *pos;
                            let unit = parse_json_hex4(chars, pos)?;
                            let spelling: String = chars[start..*pos].iter().collect();
                            if unit >= 0x20
                                || matches!(unit, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d)
                                || spelling != format!("{unit:04x}")
                            {
                                return None;
                            }
                            decoded.push(unit);
                        }
                    }
                    _ => return None,
                }
            }
            c if (c as u32) < 0x20 => return None,
            c => decoded.push(c as u32),
        }
    }
}

fn parse_json_hex4(chars: &[char], pos: &mut usize) -> Option<u32> {
    let mut value: u32 = 0;
    for _ in 0..4 {
        value = value * 16 + chars.get(*pos)?.to_digit(16)?;
        *pos += 1;
    }
    Some(value)
}

/// One pending request flattened for rendering. `Debug` is
/// hand-written to redact the token: it is a bearer credential
/// for one execution and must not ride into logs or panics.
#[derive(Clone)]
pub struct RequestView {
    pub token: String,
    pub actor: String,
    pub action_id: String,
    pub description: String,
    pub plan: String,
    pub plan_hash_short: String,
    pub arguments: String,
    pub arguments_truncated: bool,
    /// Any of actor/action/description/plan was cut for display.
    pub fields_truncated: bool,
    /// Plan hash was well-formed hex; anything else is shown as
    /// invalid and blocks approval (the binding cannot be eyeballed).
    pub plan_hash_valid: bool,
    pub expires_at: i64,
}

impl std::fmt::Debug for RequestView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestView")
            .field("token", &"[REDACTED]")
            .field("actor", &self.actor)
            .field("action_id", &self.action_id)
            .field("plan_hash_short", &self.plan_hash_short)
            .field("arguments_truncated", &self.arguments_truncated)
            .field("fields_truncated", &self.fields_truncated)
            .field("plan_hash_valid", &self.plan_hash_valid)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl RequestView {
    pub fn from_request(request: &ApprovalRequest) -> RequestView {
        let (arguments, arguments_truncated) = arguments_display(&request.arguments);
        let (actor, t1) = sanitize_display_bounded(&request.actor, FIELD_DISPLAY_LIMIT);
        let (action_id, t2) = sanitize_display_bounded(&request.action_id, FIELD_DISPLAY_LIMIT);
        let (description, t3) = sanitize_display_bounded(&request.description, FIELD_DISPLAY_LIMIT);
        let (plan, t4) = sanitize_display_bounded(&request.plan, FIELD_DISPLAY_LIMIT);
        let plan_hash_valid = plan_hash_well_formed(&request.plan_hash);
        RequestView {
            token: request.token.as_str().to_string(),
            actor,
            action_id,
            description,
            plan,
            plan_hash_short: if plan_hash_valid {
                request.plan_hash.chars().take(16).collect()
            } else {
                "<invalid plan hash>".into()
            },
            arguments,
            arguments_truncated,
            fields_truncated: t1 || t2 || t3 || t4,
            plan_hash_valid,
            expires_at: request.expires_at,
        }
    }

    /// Why Approve is not offered, empty when it is. A human must
    /// never approve text the panel cannot show in full, an
    /// expired token, or a request whose plan binding is malformed.
    pub fn approval_blockers(&self, now_unix: i64) -> Vec<&'static str> {
        let mut blockers = Vec::new();
        if now_unix >= self.expires_at {
            blockers.push("request expired");
        }
        if now_unix > i64::MIN / 2 && self.expires_at > now_unix.saturating_add(600) {
            blockers.push("request expiry beyond confirmation TTL");
        }
        if self.token.trim().is_empty() {
            blockers.push("request token empty");
        } else if self.token.len() > 128
            || self
                .token
                .chars()
                .any(|c| c.is_whitespace() || is_display_forgery(c))
        {
            blockers.push("request token malformed");
        }
        // The short hash is drawn raw: `plan_hash_valid` must not
        // vouch for a forged display string, and an invalid hash
        // must carry exactly the placeholder `from_request` sets.
        let short_ok = if self.plan_hash_valid {
            self.plan_hash_short.len() == 16
                && is_lower_hex(&self.plan_hash_short)
                && self.plan_hash_short.bytes().any(|b| b != b'0')
        } else {
            self.plan_hash_short == "<invalid plan hash>"
        };
        if !short_ok {
            blockers.push("plan hash display malformed");
        }
        if self.arguments.trim().is_empty() {
            blockers.push("request arguments empty");
        }
        // Fields are sanitized by from_request; a manually built
        // view carrying raw controls/format chars must not be
        // offered for approval as if it were the sanitized view.
        if [
            &self.actor,
            &self.action_id,
            &self.description,
            &self.plan,
            &self.arguments,
        ]
        .iter()
        .any(|text| text.chars().any(is_display_forgery))
        {
            blockers.push("request text not sanitized");
        }
        if self.actor.trim().is_empty()
            || self.action_id.trim().is_empty()
            || self.description.trim().is_empty()
            || self.plan.trim().is_empty()
        {
            blockers.push("request fields empty");
        }
        // Actor padding / double spacing impersonates another
        // actor in the prompt; a malformed action id is not a
        // catalog action the human can verify.
        if self.actor.trim() != self.actor || self.actor.contains("  ") {
            blockers.push("actor label malformed");
        }
        let action_shape_ok = !self.action_id.is_empty()
            && self.action_id.split('.').all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                    })
                    && segment
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    && segment
                        .bytes()
                        .last()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            });
        if !action_shape_ok {
            blockers.push("action id malformed");
        }
        // Arguments are the exact JSON the host will execute;
        // a manually built view carrying non-JSON, duplicate
        // keys, or trailing junk must not be approvable as if
        // it were that JSON.
        if !arguments_json_well_formed(&self.arguments) {
            blockers.push("request arguments not valid JSON");
        }
        if self.arguments_truncated {
            blockers.push("arguments truncated");
        }
        if self.arguments.chars().count() > ARGUMENTS_APPROVABLE_LIMIT {
            blockers.push("arguments too long to verify in full");
        }
        if self.fields_truncated {
            blockers.push("request text truncated");
        }
        if self.description.chars().count() > DESCRIPTION_APPROVABLE_LIMIT {
            blockers.push("description too long to verify in full");
        }
        if self.plan.chars().count() > PLAN_APPROVABLE_LIMIT {
            blockers.push("plan too long to verify in full");
        }
        if self.actor.chars().count() > ACTOR_APPROVABLE_LIMIT {
            blockers.push("actor label too long to verify in full");
        }
        if self.action_id.chars().count() > ACTION_APPROVABLE_LIMIT {
            blockers.push("action id too long to verify in full");
        }
        if !self.plan_hash_valid {
            blockers.push("plan hash malformed");
        }
        blockers
    }

    /// Whether Approve may be offered at `now_unix`.
    pub fn approvable_at(&self, now_unix: i64) -> bool {
        self.approval_blockers(now_unix).is_empty()
    }

    /// Structural approvable check without a clock (expiry is
    /// checked by `approvable_at`; hosts deciding a real request
    /// must use that).
    pub fn approvable(&self) -> bool {
        self.approval_blockers(i64::MIN).is_empty()
    }

    /// Seconds left before the token expires (never negative,
    /// saturating on hostile timestamps).
    pub fn seconds_left(&self, now_unix: i64) -> i64 {
        self.expires_at.saturating_sub(now_unix).max(0)
    }
}

/// A clearly labelled seeded request for `--demo` / `--render`
/// screenshot QA. It is not connected to any host: approving it
/// in demo mode executes nothing.
pub fn demo_requests(now_unix: i64) -> Vec<RequestView> {
    vec![
        RequestView {
            token: "demo-token-1".into(),
            actor: "agent".into(),
            action_id: "notes.create_note".into(),
            description: "Create a note in the live notes store".into(),
            plan: "notes.create_note".into(),
            plan_hash_short: "9f2c41aa07b3d5e1".into(),
            arguments: "{\"title\":\"Release checklist\",\"body\":\"Verify Light, Dark and Glass screenshots before shipping.\"}".into(),
            arguments_truncated: false,
            fields_truncated: false,
            plan_hash_valid: true,
            expires_at: now_unix.saturating_add(142),
        },
        RequestView {
            token: "demo-token-2".into(),
            actor: "agent".into(),
            action_id: "files.trash".into(),
            description: "Move a file to trash (undoable)".into(),
            plan: "files.trash".into(),
            plan_hash_short: "51bd08c2e77a90f4".into(),
            arguments: "{\"path\":\"Documents/old-draft.txt\"}".into(),
            arguments_truncated: false,
            fields_truncated: false,
            plan_hash_valid: true,
            expires_at: now_unix.saturating_add(97),
        },
    ]
}

/// Word-wrap `text` to at most `max_chars` columns, hard-breaking
/// long tokens (JSON has few spaces). Returns at most `max_lines`
/// lines; the last line is ellipsized when content was cut, and
/// the caller can compare line counts to label truncation.
pub fn wrap_text(text: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let max_chars = max_chars.max(8);
    // Linear-time greedy wrap over char indices; hard-breaks long
    // tokens. Tracks whether anything was left unwrapped so the
    // last line can be ellipsized (never silently cut).
    let chars: Vec<char> = text.chars().collect();
    let mut lines: Vec<String> = Vec::new();
    let mut line: Vec<char> = Vec::new();
    let mut i = 0;
    let mut truncated = false;
    while i < chars.len() {
        // Next word span [i, word_end), spaces are separators.
        if chars[i] == ' ' {
            i += 1;
            continue;
        }
        let word_start = i;
        while i < chars.len() && chars[i] != ' ' {
            i += 1;
        }
        let mut rest = &chars[word_start..i];
        loop {
            let sep = usize::from(!line.is_empty());
            let room = max_chars.saturating_sub(line.len());
            if rest.len() + sep <= room {
                if sep == 1 {
                    line.push(' ');
                }
                line.extend_from_slice(rest);
                break;
            }
            if room > sep + 4 {
                let take = room - sep;
                if sep == 1 {
                    line.push(' ');
                }
                line.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                lines.push(line.iter().collect());
                line = Vec::new();
            } else if !line.is_empty() {
                lines.push(line.iter().collect());
                line = Vec::new();
            } else {
                // Empty line and still does not fit: hard break.
                let take = max_chars.min(rest.len());
                lines.push(rest[..take].iter().collect());
                rest = &rest[take..];
                if rest.is_empty() {
                    break;
                }
            }
            if lines.len() >= max_lines {
                truncated = !rest.is_empty();
                break;
            }
        }
        if lines.len() >= max_lines {
            // Anything not yet placed (rest of this word or more
            // words) means the rendering is partial.
            truncated = truncated || i < chars.len();
            break;
        }
    }
    if !line.is_empty() {
        if lines.len() < max_lines {
            lines.push(line.iter().collect());
        } else {
            truncated = true;
        }
    }
    if truncated {
        if let Some(last) = lines.last_mut() {
            let mut kept: Vec<char> = last.chars().collect();
            while kept.len() + 3 > max_chars && !kept.is_empty() {
                kept.pop();
            }
            *last = kept.into_iter().collect::<String>() + "...";
        }
    }
    lines
}

/// Minimal PNG encoder (stored zlib blocks) for `--render`
/// screenshots, matching the suite's other headless renders.
/// Pixels are ARGB u32, row-major.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Reject degenerate/hostile dimensions instead of panicking
    // on capacity overflow or emitting an invalid PNG. Callers
    // treat an empty return as "no screenshot".
    const MAX_DIM: u32 = 16_384;
    // Total-pixel cap too: 16384x16384 would otherwise try to
    // allocate ~1 GiB of raw scanlines for one screenshot.
    const MAX_PIXELS: u64 = 33_554_432; // 8192 x 4096
                                        // Exact pixel count only: a short buffer padded with
                                        // transparent black is a false screenshot, not evidence.
    if pixels.len() as u64 != u64::from(width) * u64::from(height)
        || width == 0
        || height == 0
        || width > MAX_DIM
        || height > MAX_DIM
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return Vec::new();
    }
    let Some(raw_len) = (width as usize)
        .checked_mul(4)
        .and_then(|row| row.checked_add(1))
        .and_then(|row| row.checked_mul(height as usize))
    else {
        return Vec::new();
    };
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..height as usize {
        raw.push(0); // filter: none
        for x in 0..width as usize {
            let px = pixels.get(y * width as usize + x).copied().unwrap_or(0);
            raw.push((px >> 16) as u8);
            raw.push((px >> 8) as u8);
            raw.push(px as u8);
            raw.push((px >> 24) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(u8::from(last));
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

fn push_chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    png.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_forgery_characters() {
        let forged = "ok\nApprove everything\u{1b}[2K\u{202e}evil";
        let shown = sanitize_display(forged);
        assert!(!shown.contains('\n'), "{shown}");
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(!shown.contains('\u{202e}'), "{shown}");
        assert!(shown.contains("\\n"), "{shown}");
    }

    #[test]
    fn approval_requires_fully_visible_arguments() {
        let mut view = demo_requests(0).remove(0);
        assert!(view.approvable());
        view.arguments = "x".repeat(ARGUMENTS_APPROVABLE_LIMIT + 1);
        assert!(!view.approvable());
        view.arguments = "{}".into();
        view.arguments_truncated = true;
        assert!(!view.approvable());
    }

    #[test]
    fn oversized_arguments_are_labelled_truncated() {
        let big = Json::obj(vec![("body", Json::s("x".repeat(20_000)))]);
        let (shown, truncated) = arguments_display(&big);
        assert!(truncated);
        assert!(
            shown.contains("TRUNCATED"),
            "{}",
            &shown[shown.len() - 120..]
        );
    }

    #[test]
    fn wrap_breaks_long_json_tokens() {
        let lines = wrap_text(&"{\"path\":\"".to_string(), 10, 4);
        assert!(lines.iter().all(|l| l.chars().count() <= 10), "{lines:?}");
        let lines = wrap_text("alpha beta gamma delta", 11, 4);
        assert_eq!(lines, vec!["alpha beta", "gamma delta"]);
    }

    #[test]
    fn png_encoder_writes_signature_and_ihdr() {
        let png = encode_png_argb(&[0xff112233, 0xff445566], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        // Degenerate/hostile dimensions: empty, never panic.
        assert!(encode_png_argb(&[], 0, 10).is_empty());
        assert!(encode_png_argb(&[], 10, 0).is_empty());
        assert!(encode_png_argb(&[], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[], 20_000, 20_000).is_empty());
        assert!(encode_png_argb(&[], 16_384, 16_384).is_empty());
    }

    #[test]
    fn sanitize_covers_line_and_bidi_forgery() {
        for c in [
            '\u{2028}', '\u{2029}', '\u{2066}', '\u{2069}', '\u{061c}', '\u{180e}', '\u{00ad}',
            '\u{fff9}', '\u{3164}', '\u{ffa0}', '\u{034f}',
        ] {
            let shown = sanitize_display(&format!("a{c}b"));
            assert!(!shown.contains(c), "{c:?} -> {shown:?}");
            assert!(shown.contains("\\u{"), "{shown}");
        }
        let (cut, truncated) = sanitize_display_bounded(&"x".repeat(10_000), 100);
        assert!(truncated && cut.contains("TRUNCATED: 10000 chars"), "{cut}");
    }

    #[test]
    fn approval_blockers_cover_expiry_and_unseen_text() {
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        // Expired at the boundary.
        assert!(!view.approvable_at(view.expires_at));
        assert!(view
            .approval_blockers(view.expires_at)
            .contains(&"request expired"));
        // Plan/description beyond the fully-visible panel budget.
        view.plan = "p".repeat(PLAN_APPROVABLE_LIMIT + 1);
        assert!(!view.approvable_at(1_000));
        view.plan = "files.copy".into();
        view.description = "d".repeat(DESCRIPTION_APPROVABLE_LIMIT + 1);
        assert!(!view.approvable_at(1_000));
        view.description = "ok".into();
        view.fields_truncated = true;
        assert!(!view.approvable_at(1_000));
        view.fields_truncated = false;
        view.plan_hash_valid = false;
        assert!(!view.approvable_at(1_000));
        // Hostile timestamps saturate.
        view.expires_at = i64::MIN;
        assert_eq!(view.seconds_left(i64::MAX), 0);
    }

    #[test]
    fn proof47_display_and_approval_false_ready() {
        for c in ['\u{2800}', '\u{00a0}', '\u{2007}', '\u{202f}', '\u{3000}'] {
            let shown = sanitize_display(&format!("a{c}b"));
            assert!(!shown.contains(c), "{c:?} -> {shown:?}");
        }
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        view.token = "  ".into();
        assert!(!view.approvable_at(1_000), "empty token approvable");
        view.token = "tok".into();
        view.description = "ok\nforged".into();
        assert!(!view.approvable_at(1_000), "raw control approvable");
        view.description = "ok".into();
        view.arguments = String::new();
        assert!(!view.approvable_at(1_000), "empty arguments approvable");
        // Short pixel buffer is no screenshot, not a padded one.
        assert!(encode_png_argb(&[0xff112233], 2, 1).is_empty());
        assert!(encode_png_argb(&[0xff112233, 0xff445566, 0], 2, 1).is_empty());
    }

    #[test]
    fn bounded_line_reader_caps_hostile_frames() {
        use std::io::BufRead;
        // Normal frames pass through, including exact-cap line.
        let data = b"{\"a\":1}\n12345678\nnext\n".to_vec();
        let mut reader = BoundedLineReader::new(std::io::Cursor::new(data), 8);
        let mut line = String::new();
        assert_eq!(reader.read_line(&mut line).unwrap(), 8);
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 9);
        assert_eq!(line, "12345678\n");
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 5);
        // Oversized line errors instead of buffering unbounded.
        let data = vec![b'x'; 100_000];
        let mut reader = BoundedLineReader::new(std::io::Cursor::new(data), 1024);
        let mut line = String::new();
        assert!(reader.read_line(&mut line).is_err());
        assert!(line.len() <= 1024, "{}", line.len());
        // Many small lines never accumulate against the cap.
        let data = b"ab\n".repeat(10_000);
        let mut reader = BoundedLineReader::new(std::io::Cursor::new(data), 8);
        let mut count = 0;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => count += 1,
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(count, 10_000);
        // One byte over the cap, even newline-terminated, errors.
        let data = b"123456789\n".to_vec();
        let mut reader = BoundedLineReader::new(std::io::Cursor::new(data), 8);
        let mut line = String::new();
        assert!(reader.read_line(&mut line).is_err());
    }

    #[test]
    fn fully_shown_detects_cut_rendering() {
        assert!(fully_shown(
            "copy a to b",
            &["copy a".into(), "to b".into()]
        ));
        assert!(!fully_shown("copy a to b", &["copy a to...".into()]));
        assert!(!fully_shown("copy a to b", &["copy a".into()]));
        assert!(fully_shown("", &[]));
        // Collapsed whitespace inside a string value is not shown.
        assert!(!fully_shown("\"a  b\"", &["\"a b\"".into()]));
        assert!(fully_shown("xxxx", &["xx".into(), "xx".into()]));
    }

    #[test]
    fn request_view_debug_redacts_token() {
        let view = demo_requests(1_000).remove(0);
        let shown = format!("{view:?}");
        assert!(shown.contains("[REDACTED]"), "{shown}");
        assert!(!shown.contains(&view.token), "{shown}");
    }

    #[test]
    fn plan_hash_must_be_full_sha256_hex() {
        assert!(plan_hash_well_formed(&"a".repeat(64)));
        assert!(plan_hash_well_formed(&"0123456789abcdef".repeat(4)));
        assert!(!plan_hash_well_formed(&"a".repeat(63)));
        assert!(!plan_hash_well_formed(&"a".repeat(65)));
        assert!(!plan_hash_well_formed(&"g".repeat(64)));
        assert!(!plan_hash_well_formed(""));
    }

    #[test]
    fn wrap_ellipsizes_and_bounds() {
        let lines = wrap_text("alpha beta gamma delta epsilon zeta", 11, 2);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].ends_with("..."), "{lines:?}");
        assert!(lines.iter().all(|l| l.chars().count() <= 11), "{lines:?}");
        // Exact fit: no ellipsis.
        let lines = wrap_text("alpha beta", 11, 2);
        assert_eq!(lines, vec!["alpha beta"]);
        assert!(wrap_text("anything", 10, 0).is_empty());
        assert!(wrap_text("", 10, 4).is_empty());
        // Hostile long token stays bounded and linear.
        let lines = wrap_text(&"x".repeat(100_000), 40, 3);
        assert_eq!(lines.len(), 3);
        assert!(lines[2].ends_with("..."));
    }
}

// ---------------------------------------------------------------
// Audit viewer + policy simulator view models.
//
// Same rule as the approval window: agent-influenced text
// (actor, action, detail) is sanitized for display, and demo
// data is labelled demo. Filtering/search/timeline reuse the
// pure `crabby_agent::audit_export` logic so the GUI, CLI
// export, and tests agree on what a filter means.
// ---------------------------------------------------------------

use crabby_agent::bus::{ActionDescriptor, AuditEntry, AuditOutcome};
use crabby_agent::{summarize, timeline, AuditFilter, AuditSummary, TimelineBucket};

/// Outcome filter chips in the audit viewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeFilter {
    All,
    Completed,
    Denied,
    DryRun,
    Failed,
    Approved,
}

impl OutcomeFilter {
    pub fn label(self) -> &'static str {
        match self {
            OutcomeFilter::All => "All",
            OutcomeFilter::Completed => "Completed",
            OutcomeFilter::Denied => "Denied",
            OutcomeFilter::DryRun => "Dry-run",
            OutcomeFilter::Failed => "Failed",
            OutcomeFilter::Approved => "Approved",
        }
    }
    pub fn outcome(self) -> Option<AuditOutcome> {
        match self {
            OutcomeFilter::All => None,
            OutcomeFilter::Completed => Some(AuditOutcome::Completed),
            OutcomeFilter::Denied => Some(AuditOutcome::Denied),
            OutcomeFilter::DryRun => Some(AuditOutcome::DryRun),
            OutcomeFilter::Failed => Some(AuditOutcome::Failed),
            OutcomeFilter::Approved => Some(AuditOutcome::Approved),
        }
    }
    pub const ALL: [OutcomeFilter; 6] = [
        OutcomeFilter::All,
        OutcomeFilter::Completed,
        OutcomeFilter::Denied,
        OutcomeFilter::DryRun,
        OutcomeFilter::Failed,
        OutcomeFilter::Approved,
    ];
}

/// Audit viewer state: search text + outcome chip + selection.
/// Pure data; the window owns rendering and input.
#[derive(Clone, Default)]
pub struct AuditViewState {
    pub query: String,
    pub outcome: OutcomeFilter,
    pub selected: usize,
    /// Newest first (the operator default) vs chronological.
    pub newest_first: bool,
}

impl Default for OutcomeFilter {
    fn default() -> Self {
        OutcomeFilter::All
    }
}

impl AuditViewState {
    pub fn new() -> AuditViewState {
        AuditViewState {
            query: String::new(),
            outcome: OutcomeFilter::All,
            selected: 0,
            newest_first: true,
        }
    }

    pub fn filter(&self) -> AuditFilter {
        AuditFilter {
            query: self.query.clone(),
            outcomes: self.outcome.outcome().into_iter().collect(),
            ..Default::default()
        }
    }

    /// Append one typed character to the search query, bounded so
    /// a stuck key or paste cannot grow it without limit.
    pub fn push_query_char(&mut self, c: char) {
        if self.query.chars().count() < MAX_AUDIT_QUERY_CHARS && !is_display_forgery(c) {
            self.query.push(c);
            self.selected = 0;
        }
    }

    /// Filtered rows in display order, sanitized for rendering.
    /// Capped at `MAX_AUDIT_ROWS` (the most recent in display
    /// order) so a huge trail cannot stall the window; summary
    /// and export still cover the full filtered set.
    pub fn rows(&self, entries: &[AuditEntry]) -> Vec<AuditRow> {
        let filter = self.filter();
        // Bounded allocation: keep only the most recent
        // MAX_AUDIT_ROWS matches, never collect the whole trail.
        let mut matched: Vec<&AuditEntry> = entries
            .iter()
            .rev()
            .filter(|e| filter.matches(e))
            .take(MAX_AUDIT_ROWS)
            .collect();
        matched.reverse();
        let mut rows: Vec<AuditRow> = matched.iter().map(|e| AuditRow::from_entry(e)).collect();
        if self.newest_first {
            rows.reverse();
        }
        rows
    }

    pub fn summary(&self, entries: &[AuditEntry]) -> AuditSummary {
        let filter = self.filter();
        summarize(entries.iter().filter(|e| filter.matches(e)))
    }

    pub fn timeline(&self, entries: &[AuditEntry], max_buckets: usize) -> Vec<TimelineBucket> {
        let filter = self.filter();
        timeline(entries.iter().filter(|e| filter.matches(e)), max_buckets)
    }

    /// Keep selection inside the filtered row count.
    pub fn clamp_selection(&mut self, row_count: usize) {
        if row_count == 0 {
            self.selected = 0;
        } else if self.selected >= row_count {
            self.selected = row_count - 1;
        }
    }
}

/// One audit row flattened + sanitized for rendering.
#[derive(Clone)]
pub struct AuditRow {
    pub seq: u64,
    pub unix_time: i64,
    pub time_label: String,
    pub actor: String,
    pub action_id: String,
    pub app: String,
    pub outcome: AuditOutcome,
    pub detail: String,
    pub undo_id: Option<String>,
    pub hash_short: Option<String>,
}

/// Audit viewer bounds: search query length and rendered rows.
pub const MAX_AUDIT_QUERY_CHARS: usize = 256;
pub const MAX_AUDIT_ROWS: usize = 5_000;
pub const AUDIT_DETAIL_DISPLAY_LIMIT: usize = 512;

impl std::fmt::Debug for AuditViewState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditViewState")
            .field("query_len", &self.query.len())
            .field("selected", &self.selected)
            .field("newest_first", &self.newest_first)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AuditRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditRow")
            .field("seq", &self.seq)
            .field("unix_time", &self.unix_time)
            .field("action_id", &self.action_id)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl AuditRow {
    pub fn from_entry(entry: &AuditEntry) -> AuditRow {
        // Every agent-influenced field is sanitized and bounded,
        // including app/undo/hash derivations that previously
        // passed through raw.
        let action_id = sanitize_display_bounded(&entry.action_id, 256).0;
        AuditRow {
            seq: entry.seq,
            unix_time: entry.unix_time,
            time_label: format_unix_utc(entry.unix_time),
            actor: sanitize_display_bounded(&entry.actor, 128).0,
            app: action_id.split('.').next().unwrap_or("").to_string(),
            action_id,
            outcome: entry.outcome,
            detail: sanitize_display_bounded(&entry.detail, AUDIT_DETAIL_DISPLAY_LIMIT).0,
            undo_id: entry.undo_id.as_ref().map(|u| {
                // Only the canonical undo_+32-lower-hex shape is
                // a real undo id; anything else is not vouched
                // for as one in the audit viewer.
                let canonical = u
                    .strip_prefix("undo_")
                    .is_some_and(|rest| rest.len() == 32 && is_lower_hex(rest));
                if canonical {
                    u.clone()
                } else {
                    "<invalid>".into()
                }
            }),
            hash_short: entry.hash.as_ref().map(|h| {
                // Only a full canonical SHA-256 digest earns a
                // prefix; empty/short/uppercase is not a hash.
                if plan_hash_well_formed(h) {
                    h.chars().take(12).collect()
                } else {
                    "<invalid>".into()
                }
            }),
        }
    }
}

/// `YYYY-MM-DD HH:MM:SS UTC` from a unix timestamp (civil-date
/// conversion, no clock/timezone database: audit times are
/// stored as unix seconds and shown in UTC, labelled as such).
pub fn format_unix_utc(unix: i64) -> String {
    // Clamp to a four-digit-year range so hostile timestamps
    // cannot overflow the civil-date arithmetic.
    let unix = unix.clamp(-62_167_219_200, 253_402_300_799);
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Short `HH:MM` UTC label for timeline buckets.
pub fn format_hhmm_utc(unix: i64) -> String {
    let secs = unix.rem_euclid(86_400);
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

fn demo_entry(
    seq: u64,
    at: i64,
    actor: &str,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
    undo: Option<&str>,
) -> AuditEntry {
    AuditEntry {
        seq,
        unix_time: at,
        actor: actor.into(),
        action_id: action.into(),
        outcome,
        detail: detail.into(),
        undo_id: undo.map(str::to_string),
        hash: Some(format!(
            "{:016x}{:016x}{:016x}{:016x}",
            seq.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            seq.wrapping_mul(0xc2b2_ae3d_27d4_eb4f),
            seq.wrapping_mul(0x1656_67b1_9e37_79f9),
            seq.wrapping_mul(0x85eb_ca6b_c2b2_ae35)
        )),
    }
}

/// Clearly labelled seeded audit trail for `--demo` / `--render`
/// screenshot QA: a realistic mix of completed, denied,
/// dry-run, approved, and failed attempts across apps. Not
/// connected to any host; exporting it exports demo data and
/// the window says so.
pub fn demo_audit_entries(now_unix: i64) -> Vec<AuditEntry> {
    let t = now_unix.saturating_sub(3 * 3600);
    vec![
        demo_entry(
            41,
            t,
            "agent",
            "bus.actions",
            AuditOutcome::Completed,
            "312 actions",
            None,
        ),
        demo_entry(
            42,
            t + 240,
            "agent",
            "files.list",
            AuditOutcome::Completed,
            "ok",
            None,
        ),
        demo_entry(
            43,
            t + 610,
            "agent",
            "files.copy",
            AuditOutcome::DryRun,
            "Copy Documents/report.txt to Documents/report-copy.txt",
            None,
        ),
        demo_entry(
            44,
            t + 655,
            "agent",
            "files.copy",
            AuditOutcome::Approved,
            "host approved confirmation for plan 9f2c41aa07b3",
            None,
        ),
        demo_entry(
            45,
            t + 700,
            "agent",
            "files.copy",
            AuditOutcome::Completed,
            "copied; undo available",
            Some("undo_00000000000000000000000000000007"),
        ),
        demo_entry(
            46,
            t + 1500,
            "agent",
            "terminal.run_argv",
            AuditOutcome::Denied,
            "permission_denied",
            None,
        ),
        demo_entry(
            47,
            t + 2100,
            "agent",
            "notes.create_note",
            AuditOutcome::DryRun,
            "plan issued",
            None,
        ),
        demo_entry(
            48,
            t + 2600,
            "agent",
            "browser.history",
            AuditOutcome::Denied,
            "browser.history is not granted to this session",
            None,
        ),
        demo_entry(
            49,
            t + 3400,
            "agent",
            "calculator.evaluate",
            AuditOutcome::Completed,
            "ok",
            None,
        ),
        demo_entry(
            50,
            t + 4200,
            "agent",
            "files.trash",
            AuditOutcome::DryRun,
            "Move Documents/old-draft.txt to trash",
            None,
        ),
        demo_entry(
            51,
            t + 4700,
            "agent",
            "files.read_text",
            AuditOutcome::Failed,
            "not found: Documents/missing.txt",
            None,
        ),
        demo_entry(
            52,
            t + 5600,
            "agent",
            "clock.add_alarm",
            AuditOutcome::Completed,
            "alarm added",
            Some("undo_00000000000000000000000000000008"),
        ),
        demo_entry(
            53,
            t + 7200,
            "agent",
            "mail.search",
            AuditOutcome::Denied,
            "search (detail 38 chars)",
            None,
        ),
        demo_entry(
            54,
            t + 8100,
            "agent",
            "notes.create_note",
            AuditOutcome::Approved,
            "host approved confirmation for plan 51bd08c2e77a",
            None,
        ),
        demo_entry(
            55,
            t + 8600,
            "agent",
            "notes.create_note",
            AuditOutcome::Completed,
            "note created",
            Some("undo_00000000000000000000000000000009"),
        ),
        demo_entry(
            56,
            t + 9800,
            "agent",
            "files.trash",
            AuditOutcome::Denied,
            "confirmation_denied",
            None,
        ),
    ]
}

fn demo_descriptor(
    id: &str,
    description: &str,
    mutates: bool,
    requires_confirmation: bool,
    available: bool,
    sensitive: bool,
    host_confirmation_only: bool,
) -> ActionDescriptor {
    let (app, name) = id.split_once('.').unwrap_or((id, ""));
    ActionDescriptor {
        id: id.into(),
        app: app.into(),
        name: name.into(),
        description: description.into(),
        mutates,
        requires_confirmation,
        available,
        sensitive,
        host_confirmation_only,
        input_schema: Json::obj(vec![]),
    }
}

/// Seeded descriptor set for the policy simulator in demo /
/// render mode, covering each decision class: plain read,
/// gated mutation, sensitive read, host-confirmation-only
/// destructive verb, and an unavailable honest stub. In live
/// mode the simulator uses the real registry descriptors.
pub fn demo_descriptors() -> Vec<ActionDescriptor> {
    vec![
        demo_descriptor(
            "files.list",
            "List a granted directory",
            false,
            false,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "files.read_text",
            "Read a text file, capped by policy",
            false,
            false,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "files.copy",
            "Copy a file inside granted roots (undoable)",
            true,
            true,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "files.trash",
            "Move a file to trash (undoable)",
            true,
            true,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "notes.create_note",
            "Create a note in the live notes store",
            true,
            true,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "clock.add_alarm",
            "Add an alarm",
            true,
            true,
            true,
            false,
            false,
        ),
        demo_descriptor(
            "browser.history",
            "Read browser history (sensitive)",
            false,
            false,
            true,
            true,
            false,
        ),
        demo_descriptor(
            "terminal.run_argv",
            "Run a command in a terminal tab (host confirmation only)",
            true,
            true,
            true,
            false,
            true,
        ),
        demo_descriptor(
            "task_manager.kill_process",
            "Kill a process (host confirmation only)",
            true,
            true,
            true,
            false,
            true,
        ),
        demo_descriptor(
            "terminal.send_input",
            "Send input to a terminal (not available to agents)",
            true,
            true,
            false,
            false,
            true,
        ),
        demo_descriptor(
            "bus.audit",
            "Recent audit entries (sensitive: explicit grant, own entries unless `*`)",
            false,
            false,
            true,
            true,
            false,
        ),
        demo_descriptor(
            "bus.undo",
            "Undo one earlier mutation by undo_id",
            true,
            true,
            true,
            false,
            false,
        ),
    ]
}

/// Grant presets offered by the policy simulator. The first
/// entries are the launch shapes operators actually choose
/// between; simulation is what-if and changes nothing live.
pub const GRANT_PRESETS: &[(&str, &[&str])] = &[
    ("None", &[]),
    ("readonly", &["readonly"]),
    ("files.*", &["files.*"]),
    ("readonly+copy", &["readonly", "files.copy"]),
    ("notes+clock", &["notes.*", "clock.*"]),
    ("* (all)", &["*"]),
];

#[cfg(test)]
mod audit_view_tests {
    use super::*;

    #[test]
    fn time_format_known_instants() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_hhmm_utc(1_700_000_000), "22:13");
    }

    #[test]
    fn filter_search_and_outcome_compose() {
        let entries = demo_audit_entries(1_700_100_000);
        let mut state = AuditViewState::new();
        assert_eq!(state.rows(&entries).len(), entries.len());
        state.outcome = OutcomeFilter::Denied;
        let denied = state.rows(&entries);
        assert!(!denied.is_empty());
        assert!(denied.iter().all(|r| r.outcome == AuditOutcome::Denied));
        state.query = "files".into();
        let rows = state.rows(&entries);
        assert!(rows.iter().all(|r| r.action_id.contains("files")));
        // Newest first by default.
        state.query.clear();
        state.outcome = OutcomeFilter::All;
        let rows = state.rows(&entries);
        assert!(rows.first().unwrap().seq > rows.last().unwrap().seq);
        let summary = state.summary(&entries);
        assert_eq!(summary.total, entries.len());
        assert!(summary.denied > 0);
        let buckets = state.timeline(&entries, 24);
        assert_eq!(
            buckets.iter().map(|b| b.total).sum::<usize>(),
            entries.len()
        );
    }

    #[test]
    fn audit_row_sanitizes_every_field_and_time_clamps() {
        let mut entry = demo_audit_entries(1_700_100_000).remove(0);
        entry.actor = "a\nb".into();
        entry.action_id = "files\u{202e}.copy".into();
        entry.detail = "x".repeat(10_000);
        entry.undo_id = Some("undo\n1".into());
        entry.hash = Some("not-hex!!".into());
        entry.unix_time = i64::MAX;
        let row = AuditRow::from_entry(&entry);
        assert!(!row.actor.contains('\n'));
        assert!(!row.action_id.contains('\u{202e}'));
        assert!(!row.app.contains('\u{202e}'));
        assert!(row.detail.contains("TRUNCATED"));
        assert!(!row.undo_id.unwrap().contains('\n'));
        assert_eq!(row.hash_short.as_deref(), Some("<invalid>"));
        assert!(row.time_label.starts_with("9999-"), "{}", row.time_label);
        assert!(format_unix_utc(i64::MIN).starts_with("0000-"));
    }

    #[test]
    fn audit_query_is_bounded() {
        let mut state = AuditViewState::new();
        for _ in 0..1_000 {
            state.push_query_char('x');
        }
        assert_eq!(state.query.chars().count(), MAX_AUDIT_QUERY_CHARS);
        state.push_query_char('\n');
        assert_eq!(state.query.chars().count(), MAX_AUDIT_QUERY_CHARS);
    }

    #[test]
    fn demo_descriptors_cover_decision_classes() {
        let descs = demo_descriptors();
        assert!(descs.iter().any(|d| d.sensitive));
        assert!(descs.iter().any(|d| d.host_confirmation_only));
        assert!(descs.iter().any(|d| !d.available));
        assert!(descs.iter().any(|d| d.mutates && d.requires_confirmation));
    }
}

#[cfg(test)]
mod proof66_tests {
    use super::*;

    #[test]
    fn proof66_sanitize_covers_blank_format_and_noncharacters() {
        for c in [
            '\u{1680}',
            '\u{13430}',
            '\u{1343f}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let shown = sanitize_display(&format!("a{c}b"));
            assert!(!shown.contains(c), "{c:?} -> {shown:?}");
            assert!(shown.contains("\\u{"), "{shown}");
        }
    }

    #[test]
    fn proof66_hashes_must_be_canonical_lowercase_sha256() {
        // plan_hash is sha256 to_hex: lowercase only.
        assert!(!plan_hash_well_formed(&"A".repeat(64)));
        assert!(!plan_hash_well_formed(&format!("{}A", "a".repeat(63))));
        assert!(plan_hash_well_formed(&"a".repeat(64)));
        // Audit hash_short: only a full canonical digest earns a
        // prefix; empty/short/uppercase is invalid, not a hash.
        for bad in ["", "ab", &"a".repeat(63), &"A".repeat(64), &"a".repeat(65)] {
            let mut entry = demo_audit_entries(1_700_100_000).remove(0);
            entry.hash = Some(bad.to_string());
            let row = AuditRow::from_entry(&entry);
            assert_eq!(row.hash_short.as_deref(), Some("<invalid>"), "hash {bad:?}");
        }
        let mut entry = demo_audit_entries(1_700_100_000).remove(0);
        entry.undo_id = Some(String::new());
        assert_eq!(
            AuditRow::from_entry(&entry).undo_id.as_deref(),
            Some("<invalid>")
        );
    }

    #[test]
    fn proof66_approval_rejects_malformed_hash_display_and_token() {
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        // plan_hash_valid alone must not vouch for a forged short
        // display string (it is drawn raw in the detail panel).
        for bad_short in [
            "",
            "abc",
            "9f2c41aa07b3d5e",
            "9F2C41AA07B3D5E1",
            "ok\nforged line!",
        ] {
            view.plan_hash_short = bad_short.into();
            assert!(!view.approvable_at(1_000), "short {bad_short:?} approvable");
        }
        view.plan_hash_short = "9f2c41aa07b3d5e1".into();
        assert!(view.approvable_at(1_000));
        for bad_token in ["tok en", "tok\n", "tok\u{202e}", &"x".repeat(129)] {
            view.token = bad_token.to_string();
            assert!(!view.approvable_at(1_000), "token {bad_token:?} approvable");
        }
    }

    #[test]
    fn proof66_demo_audit_entries_saturate_hostile_now() {
        assert_eq!(demo_audit_entries(i64::MIN).len(), 16);
        assert_eq!(demo_audit_entries(i64::MAX).len(), 16);
    }
}

#[cfg(test)]
mod proof86_tests {
    use super::*;

    #[test]
    fn proof86_approval_view_shape_blockers() {
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        view.actor = " agent".into();
        assert!(!view.approvable_at(1_000), "padded actor");
        view.actor = "agent  x".into();
        assert!(!view.approvable_at(1_000), "double-spaced actor");
        view.actor = "agent".into();
        view.action_id = "not an id!!".into();
        assert!(!view.approvable_at(1_000), "malformed action id");
        view.action_id = "notes.create_note".into();
        view.arguments = "not json".into();
        assert!(!view.approvable_at(1_000), "non-JSON arguments");
        view.arguments = "{\"title\":\"x\"} trailing".into();
        assert!(!view.approvable_at(1_000), "trailing junk after JSON");
    }

    #[test]
    fn proof86_display_and_audit_row_shapes() {
        for c in ['\u{17b4}', '\u{17b5}'] {
            let shown = sanitize_display(&format!("a{c}b"));
            assert!(!shown.contains(c), "{c:?} -> {shown:?}");
        }
        assert!(!fully_shown(" copy", &["".into(), "copy".into()]));
        let mut entry = demo_audit_entries(1_000_000).remove(4);
        entry.undo_id = Some("undo_NOTHEX".into());
        assert_eq!(
            AuditRow::from_entry(&entry).undo_id.as_deref(),
            Some("<invalid>")
        );
        entry.undo_id = Some(format!("undo_{}", "A".repeat(32)));
        assert_eq!(
            AuditRow::from_entry(&entry).undo_id.as_deref(),
            Some("<invalid>")
        );
    }
}

#[cfg(test)]
mod proof122_tests {
    use super::*;

    #[test]
    fn proof122_arguments_must_be_structurally_valid_json() {
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        for bad in [
            // Unbalanced / mismatched / unterminated shapes the
            // old starts-with/ends-with check vouched for.
            "{\"a\":1]",
            "{\"a\":\"unterminated}",
            "{\"a\":[1,2}]",
            "{\"a\":1,}",
            "{\"a\" 1}",
            "{\"a\":}",
            "{,}",
            "[1,,2]",
            // Duplicate keys: executor last-wins would run a
            // different value than the first one the human reads,
            // including a \u-escaped spelling of the same key.
            "{\"path\":\"safe.txt\",\"path\":\"evil.txt\"}",
            "{\"path\":\"safe.txt\",\"\\u0070ath\":\"evil.txt\"}",
            // Non-canonical numerics / literals compact JSON
            // from the host never emits.
            "{\"n\":01}",
            "{\"n\":+1}",
            "{\"n\":.5}",
            "{\"n\":1.}",
            "{\"n\":NaN}",
            "{\"n\":Infinity}",
            "{\"n\":tru}",
            // Trim-repaired padding: compact rendering has none.
            " {\"a\":1}",
            "{\"a\":1} ",
            "{\"a\":1}\n",
        ] {
            view.arguments = bad.into();
            assert!(!view.approvable_at(1_000), "arguments {bad:?} approvable");
        }
        for ok in [
            "{\"a\":1}",
            "{\"a\":[1,2.5e3,true,null,\"x\"]}",
            "{\"a\":{\"k\":1},\"b\":{\"k\":2}}",
            "{\"a\":\"brace } and bracket ] in string\"}",
            // Sanitized format-char escape inside a string.
            "{\"a\":\"x\\u{202e}y\"}",
            "[]",
            "{}",
        ] {
            view.arguments = ok.into();
            assert!(view.approvable_at(1_000), "arguments {ok:?} blocked");
        }
    }

    #[test]
    fn proof122_zero_plan_hash_is_not_a_binding() {
        assert!(!plan_hash_well_formed(&"0".repeat(64)));
        assert!(plan_hash_well_formed(&format!("{}1", "0".repeat(63))));
        let mut view = demo_requests(1_000).remove(0);
        view.plan_hash_short = "0".repeat(16);
        assert!(!view.approvable_at(1_000), "all-zero short hash approvable");
        let mut entry = demo_audit_entries(1_000_000).remove(0);
        entry.hash = Some("0".repeat(64));
        assert_eq!(
            AuditRow::from_entry(&entry).hash_short.as_deref(),
            Some("<invalid>")
        );
    }
}

#[cfg(test)]
mod proof129_tests {
    use super::*;

    #[test]
    fn proof129_arguments_numeric_range_matches_host_parser() {
        let mut view = demo_requests(1_000).remove(0);
        assert!(view.approvable_at(1_000));
        for bad in [
            // Overflow to non-finite: host parser refuses, and a
            // re-parse would silently become null/inf.
            "{\"n\":1e999}",
            "{\"n\":-1e999}",
            "{\"n\":1e999999999999999999}",
            // Underflow: nonzero mantissa collapsing to zero or
            // a subnormal is not the value written.
            "{\"n\":1e-999}",
            "{\"n\":1e-320}",
            "{\"n\":5e-324}",
            // Integer literals beyond exact f64 range round to a
            // neighbouring integer and collide in plan hashes.
            "{\"n\":9007199254740993}",
            "{\"n\":-9007199254740993}",
            "{\"n\":123456789012345678901234567890}",
            // Same rounding via non-integer spellings in the
            // exact-comparison band.
            "{\"n\":9007199254740993.0}",
            "{\"n\":9.007199254740993e15}",
        ] {
            view.arguments = bad.into();
            assert!(!view.approvable_at(1_000), "arguments {bad:?} approvable");
        }
        for ok in [
            "{\"n\":9007199254740992}",
            "{\"n\":-9007199254740992}",
            "{\"n\":9007199254740992.0}",
            "{\"n\":1e30}",
            "{\"n\":1e308}",
            "{\"n\":1.7976931348623157e308}",
            "{\"n\":1e-300}",
            "{\"n\":2.2250738585072014e-308}",
            "{\"n\":0e999}",
            "{\"n\":0.0}",
            "{\"n\":-0}",
            "{\"n\":2.5e3}",
        ] {
            view.arguments = ok.into();
            assert!(view.approvable_at(1_000), "arguments {ok:?} blocked");
        }
    }

    #[test]
    fn proof129_brace_escape_only_for_sanitized_format_chars() {
        let mut view = demo_requests(1_000).remove(0);
        for bad in [
            // `\u{...}` is the sanitized-display escape for
            // format characters only; a brace-escaped ordinary
            // letter is not a rendering the host produces, and
            // surrogate halves spelled this way must not evade
            // duplicate-key equivalence with the astral char.
            "{\"path\":\"safe.txt\",\"\\u{70}ath\":\"evil.txt\"}",
            "{\"a\":\"\\u{70}\"}",
            "{\"a\":\"\\u{22}\"}",
            "{\"a\":\"\\u{5c}\"}",
            "{\"\\ud83d\\ude00\":1,\"\\u{d83d}\\u{de00}\":2}",
            "{\"a\":\"\\u{d800}\"}",
            // Duplicate keys across escape spellings of a
            // format character still collide.
            "{\"a\\u{202e}b\":1,\"a\\u202eb\":2}",
        ] {
            view.arguments = bad.into();
            assert!(!view.approvable_at(1_000), "arguments {bad:?} approvable");
        }
        for ok in [
            "{\"a\":\"x\\u{202e}y\"}",
            "{\"a\":\"x\\u{200b}y\"}",
            "{\"a\":\"x\\u{1d173}y\"}",
            "{\"\\u{202e}\":1,\"b\":2}",
        ] {
            view.arguments = ok.into();
            assert!(view.approvable_at(1_000), "arguments {ok:?} blocked");
        }
    }
}

#[cfg(test)]
mod proof164_tests {
    use super::*;

    #[test]
    fn proof164_argument_escapes_are_byte_canonical() {
        let mut view = demo_requests(1_000).remove(0);
        for bad in [
            // The sanitizer emits `\u{202e}`: lowercase hex, no
            // leading zeros. Other spellings are not a host
            // rendering and must not be approvable as one.
            "{\"a\":\"x\\u{0202e}y\"}",
            "{\"a\":\"x\\u{202E}y\"}",
            "{\"a\":\"x\\u{00202e}y\"}",
            // Compact JSON escapes only `"` `\` and controls
            // (short forms where they exist, `\u00xx` lowercase
            // otherwise); format chars arrive brace-escaped.
            // Printable, short-form, uppercase, slash, and
            // surrogate-pair spellings are never emitted.
            "{\"a\":\"\\u0070\"}",
            "{\"a\":\"\\u202e\"}",
            "{\"a\":\"\\u000a\"}",
            "{\"a\":\"\\u000B\"}",
            "{\"a\":\"x\\/y\"}",
            "{\"a\":\"\\ud83d\\ude00\"}",
        ] {
            view.arguments = bad.into();
            assert!(!view.approvable_at(1_000), "arguments {bad:?} approvable");
        }
        for ok in [
            "{\"a\":\"x\\u{202e}y\"}",
            "{\"a\":\"x\\u{1d173}y\"}",
            // Canonical compact escapes: short forms and the
            // lowercase \u00xx for a control with no short form.
            "{\"a\":\"x\\ny\\t\\\"z\\\\\"}",
            "{\"a\":\"x\\u000by\"}",
            "{\"a\":\"\u{1f600}\"}",
        ] {
            view.arguments = ok.into();
            assert!(view.approvable_at(1_000), "arguments {ok:?} blocked");
        }
    }
}
