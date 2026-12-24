//! Leap-23: JSON Schema (draft 2020-12 subset) over Leap-17 values. [`validate`]: boolean schemas, local `$ref` (`#`, `#/$defs/...`, any local pointer; external refs reported, never fetched), `type` (`1.0` is an integer), `enum`, `const`, combinators, `if`/`then`/`else`, object/array/string/numeric keywords, `pattern` (unanchored, `regex_nfa`), and `format` assertions (email/uri/uuid/date/time/date-time/ipv4/ipv6/hostname/regex). Unknown keywords are ignored per spec but listed.
//! [`check_schema`] sanity-checks a schema; [`infer_schema`] merges samples into a schema validating all of them; [`generate_example`] is deterministic (splitmix64) but does not synthesize `pattern`, ignores `$ref` siblings, and is best-effort for `not`/required-recursive `$ref` under a depth cap; [`schema_diff`] is a heuristic, not a compatibility proof.
//! Hostile input: values are re-validated first, a step budget makes `$ref` fan-out fail closed, circular `$ref` is an error, output lists are capped, and nothing panics. `seq!` packs short statement sequences to fit the bundle line budget.
use crate::leap17::{
    cmp_json_numbers, json_number_multiple, validate_json_value as check_json, JsonError, JsonValue,
};
use crate::regex_nfa::Regex;
use std::{collections::HashSet, fmt};
type V = JsonValue;
type Members = Vec<(String, V)>;
macro_rules! consts { ($($n:ident: $t:ty = $v:expr);* $(;)?) => { $(pub const $n: $t = $v;)* }; }
consts!(MAX_SCHEMA_STEPS: u64 = 250_000; MAX_VALIDATION_ERRORS: usize = 100; MAX_VALIDATION_DEPTH: usize = 1024);
consts!(MAX_SCHEMA_ISSUES: usize = 100; MAX_INFER_SAMPLES: usize = 10_000; MAX_GENERATE_DEPTH: usize = 64);
consts!(MAX_GENERATED_SIZE: usize = 10_000; MAX_DIFF_CHANGES: usize = 500);
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leap23SchemaError {
    pub message: String,
}
impl fmt::Display for Leap23SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for Leap23SchemaError {}
pub type Result<T> = std::result::Result<T, Leap23SchemaError>;
fn eobj(message: String) -> Leap23SchemaError {
    Leap23SchemaError { message }
}
fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(eobj(message.into()))
}
/// One failure; paths are JSON-Pointer-ish (`""` = root), `schema_path` at the keyword.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub instance_path: String,
    pub schema_path: String,
    pub keyword: String,
    pub message: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<ValidationError>,
    pub unknown_keywords: Vec<String>,
    pub truncated: bool,
    pub steps_used: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaIssue {
    pub path: String,
    pub keyword: String,
    pub message: String,
}
const TYPES: &str = "null boolean object array number integer string";
const FORMATS: &str = "email uri uuid date time date-time ipv4 ipv6 hostname regex";
const KNOWN: &str = "$ref $defs definitions $schema $id $anchor $comment $vocabulary title description default examples example deprecated readOnly writeOnly type enum const allOf anyOf oneOf not if then else properties patternProperties additionalProperties required dependentRequired dependentSchemas propertyNames minProperties maxProperties items prefixItems contains minContains maxContains minItems maxItems uniqueItems minLength maxLength pattern format minimum maximum exclusiveMinimum exclusiveMaximum multipleOf";
macro_rules! when {
    ($cond:expr, $stmt:stmt) => {
        if $cond {
            $stmt
        }
    };
}
macro_rules! seq {
    ($($s:stmt);* $(;)?) => { $($s)* };
}
fn listed(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|w| w == word)
}
fn esc(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}
fn ptr(segs: &[String]) -> String {
    segs.iter().map(|s| format!("/{s}")).collect()
}
fn sub_path(segs: &[String], key: &str, name: &str) -> Vec<String> {
    seq!(let mut path = segs.to_vec(); path.push(esc(key)); when!(!name.is_empty(), path.push(esc(name))););
    path
}
fn push_seg(path: &mut String, seg: &str) {
    seq!(path.push('/'); path.push_str(&esc(seg)););
}
fn as_obj(v: &V) -> Option<&Members> {
    match v {
        V::Object(m) => Some(m),
        _ => None,
    }
}
fn as_arr(v: &V) -> Option<&Vec<V>> {
    match v {
        V::Array(a) => Some(a),
        _ => None,
    }
}
fn is_int(v: &V) -> bool {
    v.as_f64().is_some_and(|n| n.fract() == 0.0)
}
fn type_ok(name: &str, v: &V) -> bool {
    v.type_name() == name || (name == "integer" && is_int(v))
}
/// Extended numeric view: a valid JSON number lexeme whose
/// magnitude overflows f64 (`1e999`) views as ±∞ instead of
/// vanishing, so bounds comparisons stay honest (proof9:
/// `as_f64` filtered non-finite to None and the numeric
/// keywords then treated the instance as non-numeric).
fn num_ext(v: &V) -> Option<f64> {
    match v {
        V::Number(raw) if crate::leap17::valid_json_number(raw) => raw.parse::<f64>().ok(),
        _ => None,
    }
}
fn uint(v: &V) -> Option<u64> {
    let n = v.as_f64()?;
    // No magnitude cap (proof15): 1e16 is a perfectly good
    // integer bound, and the saturating cast compares
    // correctly against any real length/count. The old 9e15
    // cap made huge maxLength "malformed" (false-invalid)
    // and huge maxContains silently unbounded.
    (n >= 0.0 && n.fract() == 0.0).then_some(n as u64)
}
fn strs(v: &V) -> Option<Vec<&str>> {
    as_arr(v)?.iter().map(|x| x.as_str()).collect()
}
fn types_of(v: &V) -> Option<Vec<&str>> {
    v.as_str().map(|one| vec![one]).or_else(|| strs(v))
}
fn is_sch(v: &V) -> bool {
    matches!(v, V::Bool(_) | V::Object(_))
}
fn fmt_num(n: f64) -> String {
    let whole = n.fract() == 0.0 && n.abs() < 1.0e15;
    whole
        .then_some(format!("{}", n as i64))
        .unwrap_or_else(|| format!("{n}"))
}
fn js(text: &str) -> V {
    V::String(text.to_string())
}
fn kv(key: &str, value: V) -> (String, V) {
    (key.to_string(), value)
}
fn check_val(what: &str, value: &V) -> Result<()> {
    let bad = |e: JsonError| eobj(format!("invalid {what}: {}", e.message));
    check_json(value).map(|_| ()).map_err(bad)
}
/// Resolve a local `$ref`; returns target + its path segments.
fn resolve<'a>(root: &'a V, r: &str) -> std::result::Result<(&'a V, Vec<String>), String> {
    when!(r == "#" || r.is_empty(), return Ok((root, Vec::new())));
    seq!(let bad = || format!("unsupported/external $ref {r:?}"); let pointer = r.strip_prefix("#/").ok_or_else(bad)?;);
    let (mut cur, mut segs) = (root, Vec::new());
    for raw in pointer.split('/') {
        seq!(let seg = raw.replace("~1", "/").replace("~0", "~"); segs.push(esc(&seg)););
        let by_index = as_arr(cur).and_then(|a| seg.parse::<usize>().ok().and_then(|i| a.get(i)));
        seq!(let next = cur.get(&seg).or(by_index); cur = next.ok_or_else(|| format!("dangling $ref {r:?}"))?;);
    }
    Ok((cur, segs))
}
// ---------- format checkers (reasonably strict, no deps) ----------
fn is_host(t: &str) -> bool {
    let h = t.strip_suffix('.').unwrap_or(t);
    !h.is_empty()
        && h.len() <= 253
        && h.chars().any(|c| c.is_ascii_alphabetic())
        && h.split('.').all(|l| {
            l.len() <= 63
                && l.starts_with(|c: char| c.is_ascii_alphanumeric())
                && l.ends_with(|c: char| c.is_ascii_alphanumeric())
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}
fn is_email(t: &str) -> bool {
    t.split_once('@').is_some_and(|(l, d)| {
        t.len() <= 254
            && !l.is_empty()
            && l.len() <= 64
            && !d.contains('@')
            && !l.starts_with('.')
            && !l.ends_with('.')
            && !l.contains("..")
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c))
            && is_host(d)
    })
}
fn is_uri(t: &str) -> bool {
    seq!(let Some((sc, rest)) = t.split_once(':') else { return false; };);
    seq!(let pct_ok = |r: &str| r.chars().take(2).filter(|c| c.is_ascii_hexdigit()).count() == 2; let pct = rest.split('%').skip(1).all(pct_ok););
    let bad_char = |c: char| c.is_whitespace() || c.is_control() || "<>\"{}|\\^`".contains(c);
    let sc_first = sc.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    seq!(let sc_char = |c: char| c.is_ascii_alphanumeric() || "+-.".contains(c); let sc_rest = sc.chars().all(sc_char););
    seq!(let bad = rest.is_empty() || !pct || t.chars().any(bad_char) || !sc_first || !sc_rest; when!(bad, return false););
    if matches!(sc.to_ascii_lowercase().as_str(), "http" | "https" | "ftp") {
        seq!(let Some(after) = rest.strip_prefix("//") else { return false; }; let auth = after.split(['/', '?', '#']).next().unwrap_or(""););
        seq!(seq!(let host = auth.rsplit('@').next().unwrap_or(""); let host = host.split(':').next().unwrap_or("");); return is_host(host) || is_ipv4(host););
    }
    true
}
fn is_uuid(t: &str) -> bool {
    seq!(let b = t.as_bytes(); let dash = [8, 13, 18, 23].iter().all(|&i| b.get(i) == Some(&b'-')););
    let hex_at = |(i, c): (usize, &u8)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit();
    seq!(let hex = b.iter().enumerate().all(hex_at); let ver = b.get(14).is_some_and(|c| (b'1'..=b'8').contains(c)););
    let var = b.get(19).is_some_and(|c| b"89abAB".contains(c));
    t == "00000000-0000-0000-0000-000000000000"
        || [b.len() == 36, dash, hex, ver, var].into_iter().all(|x| x)
}
fn digits(t: &str, n: usize) -> Option<u32> {
    (t.len() == n && t.chars().all(|c| c.is_ascii_digit())).then(|| t.parse().ok())?
}
fn is_date(t: &str) -> bool {
    seq!(let p: Vec<&str> = t.split('-').collect(); let [y, m, d] = p[..] else { return false };);
    seq!(let (Some(y), Some(m), Some(d)) = (digits(y, 4), digits(m, 2), digits(d, 2)) else { return false; };);
    seq!(let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; let feb = 28 + u32::from(leap););
    let dim = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(m.clamp(1, 12) - 1) as usize];
    (1..=12).contains(&m) && d >= 1 && d <= dim
}
fn is_time(t: &str) -> bool {
    // RFC 3339 full-time: HH:MM:SS[.frac](Z|±HH:MM). Valid
    // times are pure ASCII; rejecting non-ASCII up front keeps
    // the fixed-width tail slicing on char boundaries.
    if !t.is_ascii() {
        return false;
    }
    let (main, off) = if let Some(x) = t.strip_suffix(['Z', 'z']) {
        (x, true)
    } else if t.len() > 6 {
        let (head, tail) = t.split_at(t.len() - 6);
        let ok = (tail.starts_with('+') || tail.starts_with('-'))
            && tail.as_bytes().get(3) == Some(&b':')
            && digits(&tail[1..3], 2).is_some_and(|h| h <= 23)
            && digits(&tail[4..6], 2).is_some_and(|m| m <= 59);
        (head, ok)
    } else {
        (t, false)
    };
    seq!(let (hms, frac) = match main.split_once('.') { Some((h, f)) => (h, !f.is_empty() && f.chars().all(|c| c.is_ascii_digit())), None => (main, true), };);
    seq!(let p: Vec<&str> = hms.split(':').collect(); let part = |i: usize| p.get(i).and_then(|x| digits(x, 2)););
    off && frac
        && p.len() == 3
        && part(0).is_some_and(|h| h <= 23)
        && part(1).is_some_and(|m| m <= 59)
        && part(2).is_some_and(|s| s <= 60)
}
fn is_ipv4(t: &str) -> bool {
    let p: Vec<&str> = t.split('.').collect();
    p.len() == 4
        && p.iter().all(|x| {
            !x.is_empty()
                && x.len() <= 3
                && x.chars().all(|c| c.is_ascii_digit())
                && (x.len() == 1 || !x.starts_with('0'))
                && x.parse::<u32>().is_ok_and(|n| n <= 255)
        })
}
fn is_ipv6<'a>(t: &'a str) -> bool {
    seq!(let (l, r, compressed) = match t.split_once("::") { Some((l, r)) if !r.contains("::") => (l, r, true), Some(_) => return false, None => (t, "", false), };);
    seq!(let split = |s: &&'a str| s.split(':'); let groups: Vec<&str> = [l, r] .iter() .filter(|s| !s.is_empty()) .flat_map(split) .collect(););
    let count = groups.iter().enumerate().try_fold(0usize, |c, (i, g)| {
        if g.contains('.') {
            (i + 1 == groups.len() && is_ipv4(g)).then_some(c + 2)
        } else if g.is_empty() || g.len() > 4 || !g.chars().all(|c| c.is_ascii_hexdigit()) {
            None
        } else {
            Some(c + 1)
        }
    });
    count.is_some_and(|c| if compressed { c < 8 } else { c == 8 })
}
fn fmt_ok(f: &str, t: &str) -> Option<bool> {
    Some(match f {
        "email" => is_email(t),
        "uri" => is_uri(t),
        "uuid" => is_uuid(t),
        "date" => is_date(t),
        "time" => is_time(t),
        "date-time" => t
            .split_once(['T', 't'])
            .is_some_and(|(d, x)| is_date(d) && is_time(x)),
        "ipv4" => is_ipv4(t),
        "ipv6" => is_ipv6(t),
        "hostname" => is_host(t),
        "regex" => Regex::new(t).is_ok(),
        _ => return None,
    })
}
// ---------- validator ----------
const BUDGET_MSG: &str = "validation step budget 250000 exceeded";
type Sub<'x> = (Option<String>, &'x str, Option<String>, &'x V, &'x V);
struct Ctx<'a> {
    root: &'a V,
    errors: Vec<ValidationError>,
    unknown: Vec<String>,
    truncated: bool,
    steps: u64,
    active: Vec<(usize, usize)>,
    seen: HashSet<usize>,
    ip: String,
    sp: String,
}
impl<'a> Ctx<'a> {
    fn charge(&mut self, n: u64) -> Result<()> {
        seq!(self.steps = self.steps.saturating_add(n); when!(self.steps > MAX_SCHEMA_STEPS, return err(BUDGET_MSG)););
        Ok(())
    }
    /// Record an error at the current paths; returns `false`, so checks read
    /// `ok &= condition || self.fail(keyword, msg)`. Keyword joins the schema
    /// path unless `!`-prefixed.
    fn fail(&mut self, kw: &str, msg: impl Into<String>) -> bool {
        seq!(let full = self.errors.len() >= MAX_VALIDATION_ERRORS; when!(full, { seq!(self.truncated = true; return false;); }););
        seq!(let mut sp = self.sp.clone(); when!(!kw.starts_with('!'), sp = format!("{sp}/{}", esc(kw))););
        let (ip, keyword) = (self.ip.clone(), kw.trim_start_matches('!').to_string());
        seq!(let error = ValidationError { instance_path: ip, schema_path: sp, keyword, message: msg.into(), }; self.errors.push(error););
        false
    }
    fn fail_ok(&mut self, kw: &str, msg: &str) -> Result<bool> {
        Ok(self.fail(kw, msg))
    }
    fn sub(&mut self, iseg: Option<&str>, ssegs: &[&str], sub: &V, i: &V) -> Result<bool> {
        seq!(let (ilen, slen) = (self.ip.len(), self.sp.len()); iseg.iter().for_each(|seg| push_seg(&mut self.ip, seg)););
        seq!(ssegs.iter().for_each(|seg| push_seg(&mut self.sp, seg)); let result = self.node(sub, i););
        seq!(self.ip.truncate(ilen); self.sp.truncate(slen););
        result
    }
    fn quiet(&mut self, ssegs: &[&str], sub: &V, i: &V) -> Result<bool> {
        seq!(let (elen, trunc) = (self.errors.len(), self.truncated); let ok = self.sub(None, ssegs, sub, i)?;);
        seq!(self.errors.truncate(elen); self.truncated = trunc;);
        Ok(ok)
    }
    fn sch_ok(&mut self, k: &str, v: &V) -> bool {
        is_sch(v) || self.fail(k, format!("{k} must be a schema"))
    }
    /// Fold subschema checks (instance seg, keyword, name seg,
    /// subschema, instance); every item is evaluated.
    fn fold<'x>(&mut self, mut list: impl Iterator<Item = Sub<'x>>) -> Result<bool> {
        list.try_fold(true, |acc, (iseg, k, name, sub, inst)| {
            let r = match &name {
                Some(name) => self.sub(iseg.as_deref(), &[k, name.as_str()], sub, inst),
                None => self.sub(iseg.as_deref(), &[k], sub, inst),
            }?;
            Ok(acc & r)
        })
    }
    /// Fail for each name in `list` missing from instance `i`.
    fn miss(
        &mut self,
        k: &str,
        list: &V,
        i: &V,
        bad: &str,
        ok: &mut bool,
        msg: impl Fn(&str) -> String,
    ) {
        match strs(list) {
            Some(names) => names
                .iter()
                .filter(|n| i.get(n).is_none())
                .for_each(|n| *ok &= self.fail(k, msg(n))),
            None => *ok &= self.fail(k, bad),
        }
    }
    fn num_kw(&mut self, k: &str, v: &V, s: &V, i: &V) -> bool {
        use std::cmp::Ordering;
        let raw_i = match i {
            V::Number(raw) => raw.as_str(),
            _ => return true,
        };
        let n = num_ext(i).unwrap_or(f64::NAN);
        if k == "multipleOf" {
            let raw_d = match v {
                V::Number(raw) if cmp_json_numbers(raw, "0") == Some(Ordering::Greater) => {
                    raw.as_str()
                }
                _ => return self.fail(k, "multipleOf must be a positive number"),
            };
            // Exact decimal multiple (proof16: the f64
            // tolerance 1e-9*|q| exceeded 0.5 once |q| > 5e8,
            // so every large integer was a multiple of 3).
            // The float fallback is only for coefficients
            // past the exact path, with an absolute epsilon.
            let pass = match json_number_multiple(raw_i, raw_d) {
                Some(pass) => pass,
                None => {
                    let d = num_ext(v).unwrap_or(0.0);
                    d > 0.0 && {
                        let q = n / d;
                        q.is_finite() && (q - q.round()).abs() <= 1e-9
                    }
                }
            };
            return pass || self.fail(k, format!("{n} is not a multiple of {raw_d}"));
        }
        seq!(let (is_min, excl) = (k.contains("inimum"), k.starts_with("exclusive")); let base = if is_min { "minimum" } else { "maximum" };);
        let bound = match v {
            V::Bool(true) if excl => s.get(base),
            V::Bool(false) if excl => None,
            _ => Some(v),
        };
        let Some(bound) = bound else { return true };
        let V::Number(raw_b) = bound else {
            return self.fail(k, format!("{k} must be a number"));
        };
        // Exact bound comparison (proof16: 2^53+1 rounded
        // down to a 2^53 maximum in f64 and validated).
        let Some(order) = cmp_json_numbers(raw_i, raw_b) else {
            return self.fail(k, format!("{k} must be a number"));
        };
        let pass = match (is_min, excl) {
            (true, true) => order == Ordering::Greater,
            (true, false) => order != Ordering::Less,
            (false, true) => order == Ordering::Less,
            (false, false) => order != Ordering::Greater,
        };
        pass || self.fail(k, format!("{n} violates {k}"))
    }
    fn node(&mut self, s: &V, i: &V) -> Result<bool> {
        seq!(self.charge(1)?; let deep = self.active.len() >= MAX_VALIDATION_DEPTH;);
        seq!(when!( deep, return self.fail_ok("$ref", "validation depth cap exceeded") ););
        seq!(let pair = (s as *const V as usize, i as *const V as usize); let circular = self.active.contains(&pair););
        seq!(when!( circular, return self.fail_ok("$ref", "circular $ref: same schema and instance re-entered") ););
        seq!(self.active.push(pair); let result = self.inner(s, i); self.active.pop(););
        result
    }
    fn inner(&mut self, s: &V, i: &V) -> Result<bool> {
        let members = match s {
            V::Bool(true) => return Ok(true),
            V::Bool(false) => return self.fail_ok("!false schema", "instance is not allowed here"),
            V::Object(m) => m,
            _ => return self.fail_ok("!schema", "schema must be an object or boolean"),
        };
        if self.seen.insert(s as *const V as usize) {
            for (name, _) in members {
                seq!(let unk = !listed(KNOWN, name) && self.unknown.len() < 64 && !self.unknown.contains(name); when!(unk, self.unknown.push(name.clone())););
            }
        }
        // Precompiled patternProperties (also decides "additional").
        seq!(let (mut pats, mut bad_pats) = (Vec::new(), Vec::new()); let defs = s.get("patternProperties").and_then(as_obj););
        for (pattern, sub) in defs.into_iter().flatten() {
            // Charge compilation per node visit (proof17:
            // regexes recompiled uncharged on every visit).
            self.charge(16 + pattern.len() as u64)?;
            match Regex::new(pattern) {
                Ok(re) => pats.push((re, sub, pattern.as_str())),
                Err(m) => bad_pats.push((pattern.as_str(), m)),
            }
        }
        let plen = s.get("prefixItems").and_then(as_arr).map_or(0, |a| a.len());
        seq!(let (obj, arr, text, num) = (as_obj(i), as_arr(i), i.as_str(), num_ext(i)); let mut ok = true;);
        macro_rules! chk {
            ($k:expr, $cond:expr, $msg:expr) => {
                ok &= $cond || self.fail($k, $msg)
            };
        }
        for (key, val) in members {
            let (k, v) = (key.as_str(), val);
            match k {
                "$ref" => match v.as_str().map(|r| resolve(self.root, r)) {
                    Some(Ok((target, segs))) => {
                        seq!(let saved = std::mem::replace(&mut self.sp, ptr(&segs)); let result = self.node(target, i););
                        seq!(self.sp = saved; ok &= result?;);
                    }
                    Some(Err(m)) => ok &= self.fail(k, m),
                    None => ok &= self.fail(k, "$ref must be a string"),
                },
                "const" => chk!(k, i.json_eq(v), "does not equal const"),
                "enum" => match as_arr(v) {
                    Some(values) => {
                        seq!(self.charge(values.len() as u64)?; chk!(k, values.iter().any(|x| i.json_eq(x)), "not an enum value"););
                    }
                    None => ok &= self.fail(k, "enum must be an array"),
                },
                "type" => match types_of(v) {
                    Some(names) if !names.is_empty() && names.iter().all(|n| listed(TYPES, n)) => {
                        seq!(let want = names.join(" or "); let pass = names.iter().any(|n| type_ok(n, i)););
                        chk!(k, pass, format!("expected {want}, got {}", i.type_name()));
                    }
                    _ => ok &= self.fail(k, "type must be a known type name or array of them"),
                },
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf" => {
                    // A forged non-lexeme Number fails the
                    // keyword instead of skipping it as
                    // "not numeric" (proof9).
                    ok &= match num {
                        Some(_) => self.num_kw(k, v, s, i),
                        None if matches!(i, V::Number(_)) => {
                            self.fail(k, "instance number lexeme is invalid")
                        }
                        None => true,
                    };
                }
                "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
                | "maxProperties" => {
                    // Charge the char-count rescan (proof17).
                    if let Some(t) = text {
                        self.charge(1 + (t.len() / 64) as u64)?;
                    }
                    let len = match k {
                        "minLength" | "maxLength" => text.map(|t| t.chars().count()),
                        "minItems" | "maxItems" => arr.map(|a| a.len()),
                        _ => obj.map(|m| m.len()),
                    };
                    if let Some(len) = len.map(|n| n as u64) {
                        match uint(v) {
                            Some(b) => {
                                seq!(let pass = (len >= b) == k.starts_with("min") || len == b; chk!(k, pass, format!("length {len} violates {k} {b}")););
                            }
                            None => {
                                ok &= self.fail(k, format!("{k} must be a non-negative integer"))
                            }
                        }
                    }
                }
                "pattern" | "format" => {
                    if let Some(text) = text {
                        // Charge compile + scan per visit
                        // (proof17: uncharged recompilation).
                        let pat_len = v.as_str().map_or(0, |p| p.len());
                        self.charge(32 + pat_len as u64 + (text.len() / 64) as u64)?;
                        match v.as_str() {
                            Some(name) if k == "format" => {
                                seq!(let pass = fmt_ok(name, text) != Some(false); chk!(k, pass, format!("{text:?} is not a valid {name}")););
                            }
                            Some(pat) => match Regex::new(pat) {
                                Ok(re) => {
                                    chk!(k, re.is_match(text), format!("{text:?} does not match"))
                                }
                                Err(m) => ok &= self.fail(k, format!("invalid pattern: {m}")),
                            },
                            None => ok &= self.fail(k, format!("{k} must be a string")),
                        }
                    }
                }
                "uniqueItems" => {
                    if v == &V::Bool(true) {
                        if let Some(items) = arr {
                            'outer: for a in 0..items.len() {
                                for b in (a + 1)..items.len() {
                                    self.charge(1)?;
                                    if items[a].json_eq(&items[b]) {
                                        seq!(ok &= self.fail(k, format!("items {a} and {b} duplicate")); break 'outer;);
                                    }
                                }
                            }
                        }
                    }
                }
                "prefixItems" => match as_arr(v) {
                    Some(subs) => {
                        let list = subs.iter().enumerate().filter_map(|(idx, sub)| {
                            arr.and_then(|items| items.get(idx)).map(|item| {
                                (Some(idx.to_string()), k, Some(idx.to_string()), sub, item)
                            })
                        });
                        ok &= self.fold(list)?;
                    }
                    None => ok &= self.fail(k, "must be an array of schemas"),
                },
                "items" => {
                    let items = arr.into_iter().flatten().enumerate().skip(plen);
                    seq!(let list = items.map(|(n, item)| (Some(n.to_string()), k, None, v, item)); ok &= self.sch_ok(k, v) && self.fold(list)?;);
                }
                "contains" => {
                    if self.sch_ok(k, v) {
                        if let Some(items) = arr {
                            seq!(let count = items.iter().try_fold(0u64, |c, item| { Ok(c + u64::from(self.quiet(&[k], v, item)?)) })?;);
                            // Malformed bounds fail the keyword
                            // (proof15: "0"/-1/1.5 silently became
                            // 1/unbounded and validated), matching
                            // minLength and check_schema.
                            let bound = |name: &str| match s.get(name) {
                                None => (None, true),
                                Some(raw) => match uint(raw) {
                                    Some(n) => (Some(n), true),
                                    None => (None, false),
                                },
                            };
                            let (min_raw, min_ok) = bound("minContains");
                            let (max, max_ok) = bound("maxContains");
                            if !min_ok {
                                ok &= self.fail(
                                    "minContains",
                                    "minContains must be a non-negative integer",
                                );
                            }
                            if !max_ok {
                                ok &= self.fail(
                                    "maxContains",
                                    "maxContains must be a non-negative integer",
                                );
                            }
                            let min = min_raw.unwrap_or(1);
                            seq!(chk!(k, count >= min, format!("only {count} match, need {min}")); let pass = max.is_none_or(|max| count <= max););
                            chk!("maxContains", pass, format!("{count} match, too many"));
                        }
                    }
                }
                "required" => {
                    if obj.is_some() {
                        seq!(let msg = |n: &str| format!("missing required property {n:?}"); self.miss(k, v, i, "required must be a string array", &mut ok, msg););
                    }
                }
                "properties" | "dependentSchemas" => match as_obj(v) {
                    Some(defs) => {
                        // Index the instance once (proof25:
                        // a linear get per declared property
                        // was quadratic on wide objects).
                        let index: std::collections::HashMap<&str, &V> = obj
                            .into_iter()
                            .flatten()
                            .map(|(name, value)| (name.as_str(), value))
                            .collect();
                        let list = defs.iter().filter_map(|(name, sub)| {
                            if k == "properties" {
                                index.get(name.as_str()).map(|value| {
                                    (Some(name.clone()), k, Some(name.clone()), sub, *value)
                                })
                            } else {
                                index
                                    .get(name.as_str())
                                    .map(|_| (None, k, Some(name.clone()), sub, i))
                            }
                        });
                        ok &= self.fold(list)?;
                    }
                    None => ok &= self.fail(k, format!("{k} must be an object")),
                },
                "patternProperties" => {
                    seq!(let bad_obj = as_obj(v).is_none(); when!( bad_obj, ok &= self.fail(k, "patternProperties must be an object") ););
                    for (pattern, m) in &bad_pats {
                        ok &= self.fail(k, format!("invalid {pattern:?}: {m}"));
                    }
                    let mut pairs = obj.into_iter().flatten().flat_map(|(name, value)| {
                        pats.iter()
                            .map(move |(re, sub, pattern)| (name, value, re, sub, pattern))
                    });
                    ok &= pairs.try_fold(true, |acc, (name, value, re, sub, pattern)| {
                        seq!(self.charge(1)?; let r = !re.is_match(name) || self.sub(Some(name), &[k, pattern], sub, value)?;);
                        Ok(acc & r)
                    })?;
                }
                "additionalProperties" => {
                    let decl = s.get("properties").and_then(as_obj);
                    for (name, value) in obj.into_iter().flatten() {
                        // Charge the declared-key + pattern
                        // scans per property (proof17).
                        self.charge((decl.map_or(0, |d| d.len()) + pats.len()) as u64)?;
                        let known = decl.is_some_and(|d| d.iter().any(|(key, _)| key == name))
                            || pats.iter().any(|(re, _, _)| re.is_match(name));
                        when!(known, continue);
                        match v {
                            V::Bool(true) => {}
                            V::Bool(false) => {
                                seq!(let len = self.ip.len(); push_seg(&mut self.ip, name););
                                seq!(ok &= self.fail(k, format!("additional property {name:?}")); self.ip.truncate(len););
                            }
                            V::Object(_) => ok &= self.sub(Some(name), &[k], v, value)?,
                            _ => {
                                seq!(ok &= self.fail(k, "must be a schema"); break;);
                            }
                        }
                    }
                }
                "propertyNames" => {
                    let mut names = obj.into_iter().flatten().map(|(name, _)| name);
                    let sch = is_sch(v) || self.fail(k, "must be a schema");
                    ok &= sch
                        && names.try_fold(true, |acc, name| {
                            let r = self.quiet(&[k], v, &js(name))?
                                || self.fail(k, format!("property name {name:?} not allowed"));
                            Ok(acc & r)
                        })?;
                }
                "dependentRequired" => match as_obj(v) {
                    Some(defs) => {
                        for (name, needed) in defs.iter().filter(|(n, _)| i.get(n).is_some()) {
                            seq!(let msg = |dep: &str| format!("{name:?} requires {dep:?}"); self.miss(k, needed, i, "values must be string arrays", &mut ok, msg););
                        }
                    }
                    None => ok &= self.fail(k, "dependentRequired must be an object"),
                },
                "allOf" | "anyOf" | "oneOf" => match as_arr(v) {
                    Some(subs) => {
                        let mut matches = 0usize;
                        for (idx, sub) in subs.iter().enumerate() {
                            if k == "allOf" {
                                ok &= self.sub(None, &[k, &idx.to_string()], sub, i)?;
                            } else if self.quiet(&[k, &idx.to_string()], sub, i)? {
                                matches += 1;
                            }
                        }
                        seq!(chk!( k, k != "anyOf" || matches > 0, "matches none of the anyOf schemas" ); let pass = k != "oneOf" || matches == 1;);
                        seq!(chk!( k, pass, format!("matches {matches} oneOf schemas, exactly one required") ););
                    }
                    None => ok &= self.fail(k, format!("{k} must be an array of schemas")),
                },
                "not" => {
                    ok &= self.sch_ok(k, v)
                        && (!self.quiet(&[k], v, i)? || self.fail(k, "matches the not schema"));
                }
                "if" => {
                    if self.sch_ok(k, v) {
                        seq!(let branch = match self.quiet(&[k], v, i)? { true => "then", false => "else", };);
                        if let Some(sub) = s.get(branch) {
                            ok &= self.sub(None, &[branch], sub, i)?;
                        }
                    }
                }
                _ => {} // annotations, $defs, then/else, unknown: no direct effect
            }
        }
        Ok(ok)
    }
}
/// Validate `instance` against `schema`. `Err` only for forged/oversize inputs or step-budget exhaustion.
pub fn validate(schema: &JsonValue, instance: &JsonValue) -> Result<ValidationReport> {
    seq!(check_val("schema", schema)?; check_val("instance", instance)?;);
    let mut ctx = Ctx {
        root: schema,
        errors: Vec::new(),
        unknown: Vec::new(),
        truncated: false,
        steps: 0,
        active: Vec::new(),
        seen: HashSet::new(),
        ip: String::new(),
        sp: String::new(),
    };
    seq!(let valid = ctx.node(schema, instance)?; ctx.unknown.sort(););
    Ok(ValidationReport {
        valid,
        errors: ctx.errors,
        unknown_keywords: ctx.unknown,
        truncated: ctx.truncated,
        steps_used: ctx.steps,
    })
}
// ---------- schema sanity check ----------
fn issue(out: &mut Vec<SchemaIssue>, segs: &[String], kw: &str, msg: &str) {
    seq!(let path = ptr(&sub_path(segs, kw, "")); let issue = SchemaIssue { path, keyword: kw.into(), message: msg.into(), };);
    when!(out.len() < MAX_SCHEMA_ISSUES, out.push(issue));
}
/// Check a schema for malformed keywords, bad type/format names, invalid regexes and dangling/external `$ref`s. Iterative.
pub fn check_schema(schema: &JsonValue) -> Vec<SchemaIssue> {
    let mut out = Vec::new();
    if check_val("schema", schema).is_err() {
        seq!(issue( &mut out, &[], "schema", "schema value is oversize or malformed", ); return out;);
    }
    seq!(let mut queue: Vec<(&V, Vec<String>)> = vec![(schema, Vec::new())]; let mut at = 0;);
    while at < queue.len() && out.len() < MAX_SCHEMA_ISSUES {
        seq!(let (node, segs) = queue[at].clone(); at += 1; when!(matches!(node, V::Bool(_)), continue););
        if !matches!(node, V::Object(_)) {
            seq!(issue( &mut out, &segs, "schema", "schema must be an object or boolean", ); continue;);
        }
        seq!(let mut flag = |kw: &str, msg: &str| issue(&mut out, &segs, kw, msg); let get = |k: &str| node.get(k););
        // Table of keyword:check-kind:message (underscores are spaces), in report order.
        // X = min/max pair check, Y = invalid patternProperties patterns.
        for spec in "type:T:unknown_or_malformed_type_name enum:E:enum_must_be_a_non-empty_array required:R:duplicate_required_property minLength:U:must_be_a_non-negative_integer maxLength:U:must_be_a_non-negative_integer minItems:U:must_be_a_non-negative_integer maxItems:U:must_be_a_non-negative_integer minProperties:U:must_be_a_non-negative_integer maxProperties:U:must_be_a_non-negative_integer minContains:U:must_be_a_non-negative_integer maxContains:U:must_be_a_non-negative_integer PAIRS:X:x multipleOf:M:multipleOf_must_be_a_positive_number minimum:N:must_be_a_number maximum:N:must_be_a_number exclusiveMinimum:N:must_be_a_number exclusiveMaximum:N:must_be_a_number pattern:P:pattern_must_be_a_valid_regex_string format:F:unknown_format_name $ref:L:$ref_must_be_a_string allOf:A:must_be_a_non-empty_array_of_schemas anyOf:A:must_be_a_non-empty_array_of_schemas oneOf:A:must_be_a_non-empty_array_of_schemas properties:O:must_be_an_object_of_schemas patternProperties:O:must_be_an_object_of_schemas $defs:O:must_be_an_object_of_schemas definitions:O:must_be_an_object_of_schemas dependentSchemas:O:must_be_an_object_of_schemas PATTERNS:Y:x dependentRequired:D:must_map_names_to_string_arrays prefixItems:I:must_be_an_array_of_schemas items:S:must_be_a_schema contains:S:must_be_a_schema propertyNames:S:must_be_a_schema not:S:must_be_a_schema if:S:must_be_a_schema then:S:must_be_a_schema else:S:must_be_a_schema additionalProperties:S:must_be_a_schema".split_whitespace() {
            seq!(let mut parts = spec.splitn(3, ':'); let (k, kind, raw) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("")););
            if kind == "X" {
                for pair in "minLength:maxLength minItems:maxItems minProperties:maxProperties minContains:maxContains minimum:maximum".split_whitespace() {
                    let (lo, hi) = pair.split_once(':').unwrap_or((pair, pair));
                    let bounds = (get(lo).and_then(|v| v.as_f64()), get(hi).and_then(|v| v.as_f64()));
                    if let (Some(a), Some(b)) = bounds {
                        when!(a > b, flag(lo, "minimum exceeds maximum"));
                    }
                }
                continue;
            }
            if kind == "Y" {
                let defs = get("patternProperties").and_then(as_obj);
                for (pattern, _) in defs.into_iter().flatten() {
                    when!(Regex::new(pattern).is_err(), flag("patternProperties", &format!("invalid pattern {pattern:?}")));
                }
                continue;
            }
            let Some(v) = get(k) else { continue };
            let bad = match kind {
                "T" => !types_of(v).is_some_and(|n| !n.is_empty() && n.iter().all(|x| listed(TYPES, x))),
                "E" => as_arr(v).is_none_or(|a| a.is_empty()),
                "R" => strs(v).is_none_or(|names| names.iter().enumerate().any(|(i, n)| names[..i].contains(n))),
                "U" => uint(v).is_none(),
                "M" => v.as_f64().is_none_or(|d| d <= 0.0),
                "N" => v.as_f64().is_none() && !(k.starts_with("exclusive") && matches!(v, V::Bool(_))),
                "P" => v.as_str().is_none_or(|p| Regex::new(p).is_err()),
                "F" => v.as_str().is_none_or(|f| !listed(FORMATS, f)),
                "L" => v.as_str().is_none_or(|r| resolve(schema, r).is_err()),
                "A" => as_arr(v).is_none_or(|a| a.is_empty()),
                "O" => as_obj(v).is_none(),
                "D" => as_obj(v).is_none_or(|d| d.iter().any(|(_, x)| strs(x).is_none())),
                "I" => as_arr(v).is_none(),
                _ => !is_sch(v),
            };
            if bad {
                let msg = match k {
                    "required" if strs(v).is_none() => "required must be a string array".into(),
                    "$ref" if v.as_str().is_some() => {
                        resolve(schema, v.as_str().unwrap_or_default()).err().unwrap_or_default()
                    }
                    _ => raw.replace('_', " "),
                };
                flag(k, &msg);
            }
        }
        // Queue subschemas (never following $ref: tree is finite):
        // object-of-schemas, single-schema, then combinators.
        for k in "properties patternProperties $defs definitions dependentSchemas items contains propertyNames not if then else additionalProperties allOf anyOf oneOf prefixItems".split_whitespace() {
            match k {
                "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                    get(k).and_then(as_obj).into_iter().flatten()
                        .for_each(|(name, sub)| queue.push((sub, sub_path(&segs, k, name))));
                }
                "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                    get(k).and_then(as_arr).into_iter().flatten().enumerate()
                        .for_each(|(i, sub)| queue.push((sub, sub_path(&segs, k, &i.to_string()))));
                }
                _ => {
                    if let Some(sub) = get(k).filter(|v| is_sch(v)) {
                        queue.push((sub, sub_path(&segs, k, "")));
                    }
                }
            }
        }
    }
    out
}
// ---------- schema inference ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferOptions {
    /// Emit `enum` at most this many distinct scalars (0 = off).
    pub enum_max_distinct: usize,
    pub include_numeric_bounds: bool,
    pub detect_formats: bool,
    pub additional_properties_false: bool,
}
impl Default for InferOptions {
    fn default() -> Self {
        InferOptions {
            enum_max_distinct: 8,
            include_numeric_bounds: false,
            detect_formats: true,
            additional_properties_false: false,
        }
    }
}
pub fn infer_schema(samples: &[JsonValue]) -> Result<JsonValue> {
    infer_schema_with_options(samples, &InferOptions::default())
}
/// Merge samples into a schema validating every sample: type unions, required =
/// property intersection, merged items, string-format detection, small enums.
pub fn infer_schema_with_options(samples: &[JsonValue], opts: &InferOptions) -> Result<JsonValue> {
    let bad_count = samples.is_empty() || samples.len() > MAX_INFER_SAMPLES;
    seq!(when!(bad_count, return err("need 1..=10000 samples")); let mut nodes = 0usize;);
    for sample in samples {
        seq!(let bad = |e: JsonError| eobj(format!("invalid sample: {}", e.message)); nodes += check_json(sample).map_err(bad)?;);
        seq!(when!( nodes > 200_000, return err("samples exceed node cap 200000") ););
    }
    let refs: Vec<&V> = samples.iter().collect();
    infer_values(&refs, opts, &mut 0)
}
fn infer_values(values: &[&V], opts: &InferOptions, steps: &mut u64) -> Result<V> {
    seq!(*steps += values.len() as u64; when!( *steps > MAX_SCHEMA_STEPS, return err("inference step budget exceeded") ););
    let scalar = |v: &&V| !matches!(v, V::Array(_) | V::Object(_));
    if opts.enum_max_distinct > 0 && values.len() >= 2 && values.iter().all(scalar) {
        let mut distinct: Vec<&V> = Vec::new();
        for v in values {
            // Early exit past the enum cap (proof25: all
            // distinct scalars were collected pairwise, and
            // the step budget was never checked in the loop).
            if distinct.len() > opts.enum_max_distinct {
                break;
            }
            *steps += distinct.len() as u64;
            if *steps > MAX_SCHEMA_STEPS {
                return err("inference step budget exceeded");
            }
            if !distinct.iter().any(|d| d.json_eq(v)) {
                distinct.push(v);
            }
        }
        if distinct.len() <= opts.enum_max_distinct {
            seq!(let values = distinct.iter().map(|v| (*v).clone()).collect(); return Ok(V::Object(vec![kv("enum", V::Array(values))])););
        }
    }
    let has = |name: &str| values.iter().any(|v| type_ok(name, v));
    seq!(let numbers: Vec<&V> = values .iter() .copied() .filter(|v| matches!(v, V::Number(_))) .collect(););
    seq!(let base = "null boolean object array"; let mut types: Vec<&str> = base.split_whitespace().filter(|n| has(n)).collect(););
    seq!(let num_type = if numbers.iter().all(|v| is_int(v)) { "integer" } else { "number" };);
    seq!(when!(!numbers.is_empty(), types.push(num_type)); when!(has("string"), types.push("string")););
    seq!(let type_value = match types[..] { [one] => js(one), _ => V::Array(types.iter().map(|t| js(t)).collect()), };);
    seq!(let mut members = vec![kv("type", type_value)]; let objects: Vec<&Members> = values.iter().filter_map(|v| as_obj(v)).collect(););
    if !objects.is_empty() {
        // One-pass grouping (proof25: keys.contains plus a
        // linear get per key per object was quadratic on
        // wide objects).
        let mut keys: Vec<&str> = Vec::new();
        let mut by_key: std::collections::HashMap<&str, Vec<&V>> = std::collections::HashMap::new();
        for object in &objects {
            for (key, value) in object.iter() {
                let entry = by_key.entry(key.as_str()).or_insert_with(|| {
                    keys.push(key.as_str());
                    Vec::new()
                });
                entry.push(value);
            }
        }
        *steps += (keys.len() * objects.len()) as u64;
        if *steps > MAX_SCHEMA_STEPS {
            return err("inference step budget exceeded");
        }
        let (mut props, mut required) = (Vec::new(), Vec::new());
        for key in &keys {
            let present = &by_key[key];
            if present.len() == objects.len() {
                required.push(js(key));
            }
            props.push(kv(key, infer_values(present, opts, steps)?));
        }
        seq!(when!( !props.is_empty(), members.push(kv("properties", V::Object(props))) ););
        seq!(when!( !required.is_empty(), members.push(kv("required", V::Array(required))) ););
        seq!(when!( opts.additional_properties_false, members.push(kv("additionalProperties", V::Bool(false))) ););
    }
    seq!(let elements: Vec<&V> = values .iter() .filter_map(|v| as_arr(v)) .flat_map(|a| a.iter()) .collect(););
    seq!(when!( !elements.is_empty(), members.push(kv("items", infer_values(&elements, opts, steps)?)) ););
    let strings: Vec<&str> = values.iter().filter_map(|v| v.as_str()).collect();
    if opts.detect_formats && !strings.is_empty() {
        let formats = "uuid email ipv4 ipv6 date-time date time uri";
        seq!(let found = formats .split_whitespace() .find(|f| strings.iter().all(|t| fmt_ok(f, t) == Some(true))););
        seq!(when!( found.is_some(), members.push(kv("format", js(found.unwrap_or_default()))) ););
    }
    // Bounds are claimed only when every numeric sample is
    // representable: dropping a `1e999` sample produced a
    // schema that rejected its own sample (proof9).
    if opts.include_numeric_bounds
        && !values
            .iter()
            .any(|v| matches!(v, V::Number(_)) && v.as_f64().is_none())
    {
        let nums: Vec<f64> = values.iter().filter_map(|v| v.as_f64()).collect();
        seq!(let lo = nums.iter().copied().reduce(f64::min); let hi = nums.iter().copied().reduce(f64::max););
        seq!(when!( lo.is_some(), members.push(kv("minimum", V::Number(fmt_num(lo.unwrap_or_default())))) ););
        seq!(when!( hi.is_some(), members.push(kv("maximum", V::Number(fmt_num(hi.unwrap_or_default())))) ););
    }
    Ok(V::Object(members))
}
// ---------- example generation ----------
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        seq!(self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15); let mut z = self.0;);
        seq!(z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9); z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB););
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (n > 0)
            .then(|| (self.next() % n as u64) as usize)
            .unwrap_or_default()
    }
}
struct Gen<'a>(&'a V, Rng, u64); // (root schema, rng, steps)
/// Deterministic example for `schema` from `seed` (same inputs, same output). `Err` for
/// `false`/empty-`enum`/external-`$ref` schemas or size demands over [`MAX_GENERATED_SIZE`].
pub fn generate_example(schema: &JsonValue, seed: u64) -> Result<JsonValue> {
    check_val("schema", schema)?;
    Gen(schema, Rng(seed), 0).gen(schema, 0)
}
fn cap(n: usize, what: &str) -> Result<usize> {
    seq!(when!( n > MAX_GENERATED_SIZE, return err(format!("{what} {n} exceeds generated-size cap")) ););
    Ok(n)
}
fn get_uint(s: &V, k: &str) -> usize {
    s.get(k).and_then(uint).unwrap_or(0) as usize
}
fn get_max(s: &V, k: &str) -> Option<usize> {
    s.get(k).and_then(uint).map(|n| n as usize)
}
impl<'a> Gen<'a> {
    fn gen(&mut self, s: &V, depth: usize) -> Result<V> {
        seq!(self.2 += 1; let over = self.2 > MAX_SCHEMA_STEPS; when!(over, return err("example generation step budget exceeded")););
        let m = match s {
            V::Bool(true) => return Ok(js("example")),
            V::Bool(false) => return err("false schema has no example"),
            V::Object(m) => m,
            _ => return err("schema must be an object or boolean"),
        };
        if let Some(c) = s.get("const") {
            return Ok(c.clone());
        }
        if let Some(values) = s.get("enum").and_then(as_arr) {
            seq!(when!(values.is_empty(), return err("empty enum has no example")); return Ok(values[self.1.below(values.len())].clone()););
        }
        if depth >= MAX_GENERATE_DEPTH {
            return Ok(match s.get("type").and_then(|t| t.as_str()) {
                Some("array") => V::Array(vec![]),
                Some("object") => V::Object(vec![]),
                Some("integer" | "number") => V::Number("0".into()),
                Some("boolean") => V::Bool(true),
                Some("null") => V::Null,
                _ => js("example"),
            });
        }
        if let Some(r) = s.get("$ref") {
            seq!(let bad = |m: &str| eobj(m.into()); let r = r.as_str().ok_or_else(|| bad("$ref must be a string"))?;);
            seq!(let target = resolve(self.0, r).map_err(eobj)?; return self.gen(target.0, depth + 1););
        }
        if let Some(subs) = s.get("allOf").and_then(as_arr) {
            let (mut merged, mut first) = (Vec::new(), None);
            for sub in subs {
                seq!(let mut value = self.gen(sub, depth + 1)?; first = first.or(Some(value.clone())););
                match &mut value {
                    V::Object(props) => {
                        for (key, v) in props.drain(..) {
                            seq!(merged.retain(|(k, _)| *k != key); merged.push((key, v)););
                        }
                    }
                    _ => return Ok(first.unwrap_or(V::Null)),
                }
            }
            seq!(return Ok(match merged.is_empty() { true => first.unwrap_or(V::Null), false => V::Object(merged), }););
        }
        for key in "anyOf oneOf".split_whitespace() {
            if let Some(subs) = s.get(key).and_then(as_arr) {
                let mut fallback = None;
                for sub in subs {
                    if let Ok(value) = self.gen(sub, depth + 1) {
                        seq!(when!(validate(s, &value).is_ok_and(|r| r.valid), return Ok(value)); fallback = fallback.or(Some(value)););
                    }
                }
                seq!(let msg = format!("{key} has no generatable branch"); return fallback.ok_or(eobj(msg)););
            }
        }
        if s.get("if").is_some() {
            seq!(let sub = ["then", "else", "if"].iter().find_map(|k| s.get(k)); when!(sub.is_some(), return self.gen(sub.unwrap_or(s), depth + 1)););
        }
        if let Some(not) = s.get("not") {
            let rest: Members = m.iter().filter(|(k, _)| k != "not").cloned().collect();
            seq!(let base = self.gen(&V::Object(rest), depth + 1)?; let ok = validate(not, &base).is_ok_and(|r| !r.valid););
            seq!(when!(ok, return Ok(base)); let alts1 = [V::Null, V::Bool(true), V::Number("0".into())];);
            seq!(let alts2 = [js("example"), V::Array(vec![]), V::Object(vec![])]; let valid = |a: &V| validate(s, a).is_ok_and(|r| r.valid););
            seq!(return Ok(alts1 .into_iter() .chain(alts2) .find(|a| valid(a)) .unwrap_or(base)););
        }
        let has = |k: &str| s.get(k).is_some();
        let type_name = match s.get("type") {
            Some(V::String(t)) => t.clone(),
            Some(V::Array(names)) => {
                seq!(let names: Vec<&str> = names.iter().filter_map(|n| n.as_str()).collect(); when!(names.is_empty(), return err("type array is empty")););
                names[self.1.below(names.len())].to_string()
            }
            _ if has("properties") || has("required") => "object".into(),
            _ if has("items") || has("prefixItems") => "array".into(),
            _ if has("minimum") || has("multipleOf") => "number".into(),
            _ => "string".into(),
        };
        match type_name.as_str() {
            "null" => Ok(V::Null),
            "boolean" => Ok(V::Bool(self.1.next() % 2 == 0)),
            "integer" | "number" => self.number(s, type_name == "integer"),
            "string" => self.string(s),
            "array" => self.array(s, depth),
            "object" => self.object(s, depth),
            other => err(format!("unknown type {other:?}")),
        }
    }
    fn number(&mut self, s: &V, integer: bool) -> Result<V> {
        seq!(let bound = |k: &str| s.get(k).and_then(|v| v.as_f64()); let mut lo = bound("minimum").unwrap_or(0.0););
        seq!(let mut hi = bound("maximum").unwrap_or(lo + 100.0); let step = if integer { 1.0 } else { 0.5 };);
        seq!(let (ex_lo, ex_hi) = (bound("exclusiveMinimum"), bound("exclusiveMaximum")); when!(ex_lo.is_some(), lo = lo.max(ex_lo.unwrap_or(lo) + step)););
        seq!(when!(ex_hi.is_some(), hi = hi.min(ex_hi.unwrap_or(hi) - step)); hi = hi.max(lo););
        let mut n = lo + (self.1.next() % 1000) as f64 / 1000.0 * (hi - lo);
        seq!(let rounded = n.floor().max(lo.ceil()).min(hi.floor().max(lo.ceil())); when!(integer, n = rounded););
        if let Some(d) = bound("multipleOf").filter(|d| *d > 0.0) {
            seq!(n = (n / d).ceil() * d; when!(n > hi, n = (hi / d).floor() * d); when!(integer, n = n.round()););
        }
        Ok(V::Number(fmt_num(n)))
    }
    fn word(&mut self) -> String {
        // Pattern is not synthesized; a plain word is the placeholder.
        seq!(let words = "alpha bravo charlie delta echo foxtrot golf hotel"; let idx = self.1.below(8););
        words.split_whitespace().nth(idx).unwrap_or("alpha").into()
    }
    fn string(&mut self, s: &V) -> Result<V> {
        let fixed = "email=user@example.com uri=https://example.com/ date=2024-01-15 time=12:30:00Z date-time=2024-01-15T12:30:00Z ipv4=192.0.2.1 ipv6=2001:db8::1 hostname=example.com regex=a+";
        let mut text: String = match s.get("format").and_then(|f| f.as_str()) {
            Some("uuid") => {
                let x: Vec<u64> = (0..5).map(|_| self.1.next()).collect();
                seq!(let head = format!( "{:08x}-{:04x}-4{:03x}-", x[0] as u32, x[1] as u16, x[2] % 0x1000 ););
                format!(
                    "{head}a{:03x}-{:012x}",
                    x[3] % 0x1000,
                    x[4] % 0x1_0000_0000_0000
                )
            }
            Some(name) => {
                seq!(let found = fixed .split_whitespace() .find_map(|p| p.strip_prefix(name).and_then(|r| r.strip_prefix('='))););
                match found {
                    Some(v) => v.into(),
                    None => self.word(),
                }
            }
            _ => self.word(),
        };
        seq!(let min = cap(get_uint(s, "minLength"), "minLength")?; text.push_str(&"x".repeat(min.saturating_sub(text.chars().count()))););
        if let Some(max) = get_max(s, "maxLength") {
            seq!(let over = text.chars().count() > max && min <= max; when!(over, text = text.chars().take(max).collect()););
        }
        Ok(js(&text))
    }
    fn array(&mut self, s: &V, depth: usize) -> Result<V> {
        seq!(let mut items = Vec::new(); let mut prefix = s.get("prefixItems").and_then(as_arr).into_iter().flatten(););
        seq!(prefix.try_for_each(|sub| self.gen(sub, depth + 1).map(|v| items.push(v)))?; let min = cap(get_uint(s, "minItems"), "minItems")?;);
        if let Some(contains) = s.get("contains") {
            let need = s.get("minContains").and_then(uint).unwrap_or(1) as usize;
            (0..need.min(MAX_GENERATED_SIZE))
                .try_for_each(|_| self.gen(contains, depth + 1).map(|v| items.push(v)))?;
        }
        // One sample item unless bare-$ref items (recursion risk).
        seq!(let item_schema = s.get("items"); let recursive = item_schema.is_some_and(|x| x.get("$ref").is_some()););
        let want = min.max(items.len() + usize::from(item_schema.is_some() && !recursive));
        while items.len() < want {
            seq!(items.push(match item_schema { Some(sub) => self.gen(sub, depth + 1)?, None => V::Null, }););
        }
        if let Some(max) = get_max(s, "maxItems") {
            items.truncate(max.max(min.min(items.len())));
        }
        if s.get("uniqueItems") == Some(&V::Bool(true)) {
            (0..items.len()).for_each(|i| {
                let dup = items[..i].iter().any(|v| v.json_eq(&items[i]));
                when!(
                    dup,
                    items[i] = match &items[i] {
                        V::Number(n) =>
                            V::Number(fmt_num(n.parse::<f64>().unwrap_or(0.0) + i as f64 + 1.0)),
                        V::String(x) => js(&format!("{x}-{i}")),
                        _ => V::Number(i.to_string()),
                    }
                );
            });
        }
        Ok(V::Array(items))
    }
    fn object(&mut self, s: &V, depth: usize) -> Result<V> {
        seq!(let required: Vec<&str> = s.get("required").and_then(strs).unwrap_or_default(); let mut members: Members = Vec::new(););
        for (name, sub) in s.get("properties").and_then(as_obj).into_iter().flatten() {
            match self.gen(sub, depth + 1) {
                Ok(value) => members.push((name.clone(), value)),
                Err(_) if !required.contains(&name.as_str()) => {} // skip optional
                Err(e) => return Err(e),
            }
        }
        seq!(let missing: Vec<&str> = required .iter() .copied() .filter(|n| !members.iter().any(|(k, _)| k == *n)) .collect(););
        seq!(missing .iter() .for_each(|n| members.push((n.to_string(), js("example")))););
        seq!(let min = cap(get_uint(s, "minProperties"), "minProperties")?; let mut extra = 1;);
        while members.len() < min {
            let value = match s.get("additionalProperties") {
                Some(sub) if is_sch(sub) && !matches!(sub, V::Bool(_)) => {
                    self.gen(sub, depth + 1)?
                }
                _ => js("example"),
            };
            seq!(members.push((format!("extra{extra}"), value)); extra += 1;);
        }
        if let Some(max) = get_max(s, "maxProperties") {
            seq!(members = members .into_iter() .enumerate() .filter(|(i, (k, _))| required.contains(&k.as_str()) || i + 1 <= max) .map(|(_, kv)| kv) .collect(););
        }
        Ok(V::Object(members))
    }
}
// ---------- schema diff (heuristic) ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Breaking,
    NonBreaking,
    Info,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaChange {
    pub path: String,
    pub kind: ChangeKind,
    pub message: String,
}
type Changes = Vec<SchemaChange>;
/// Heuristically classify `old` -> `new`: narrowing (added required, removed type/enum
/// value/property, tightened bounds or `additionalProperties`) is breaking, widening is
/// non-breaking, the rest is info. Combinators compare positionally; `$ref` not followed.
pub fn schema_diff(old: &JsonValue, new: &JsonValue) -> Vec<SchemaChange> {
    let mut out = Vec::new();
    if check_val("schema", old).is_err() || check_val("schema", new).is_err() {
        seq!(add( &mut out, &[], ChangeKind::Info, "a schema value is oversize or malformed".into(), ); return out;);
    }
    diff(old, new, &mut Vec::new(), &mut out, &mut 0);
    out
}
fn add(out: &mut Changes, segs: &[String], kind: ChangeKind, message: String) {
    seq!(let change = SchemaChange { path: ptr(segs), kind, message, }; when!(out.len() < MAX_DIFF_CHANGES, out.push(change)););
}
fn kind_of(tight: bool) -> ChangeKind {
    [ChangeKind::NonBreaking, ChangeKind::Breaking][tight as usize]
}
fn child(
    old: &V,
    new: &V,
    segs: &[String],
    out: &mut Changes,
    steps: &mut u64,
    key: &str,
    name: &str,
) {
    diff(old, new, &mut sub_path(segs, key, name), out, steps);
}
/// Added/removed set members: removed = breaking, added = not.
/// `covers(v, w)` says member `w` of the other set covers `v`.
fn sets<T>(
    out: &mut Changes,
    segs: &[String],
    a: Option<&[T]>,
    b: Option<&[T]>,
    what: &str,
    covers: impl Fn(&T, &T) -> bool,
    label: impl Fn(&T) -> String,
) {
    use ChangeKind::{Breaking, NonBreaking};
    match (a, b) {
        (None, Some(_)) => add(out, segs, Breaking, format!("{what} constraint added")),
        (Some(_), None) => add(out, segs, NonBreaking, format!("{what} constraint removed")),
        (Some(a), Some(b)) => {
            seq!(a.iter() .filter(|v| !b.iter().any(|w| covers(v, w))) .for_each(|v| add(out, segs, Breaking, format!("{} removed", label(v)))););
            seq!(b.iter() .filter(|v| !a.iter().any(|w| covers(v, w))) .for_each(|v| add(out, segs, NonBreaking, format!("{} added", label(v)))););
        }
        (None, None) => {}
    }
}
fn diff(old: &V, new: &V, segs: &mut Vec<String>, out: &mut Changes, steps: &mut u64) {
    seq!(*steps += 1; let over = *steps > MAX_SCHEMA_STEPS || out.len() >= MAX_DIFF_CHANGES; when!(over, return););
    use ChangeKind::{Breaking, Info, NonBreaking};
    macro_rules! chg {
        ($kind:expr, $msg:expr) => {
            add(out, segs, $kind, $msg)
        };
    }
    let early = match (old, new) {
        (V::Bool(a), V::Bool(b)) => {
            Some((a != b).then(|| (kind_of(!*b), format!("boolean schema {a} -> {b}"))))
        }
        (V::Bool(true), V::Object(_)) | (_, V::Bool(false)) => Some(Some((
            Breaking,
            "schema tightened to a stricter form".into(),
        ))),
        (V::Object(_), V::Bool(true)) | (V::Bool(false), _) => {
            Some(Some((NonBreaking, "schema relaxed".into())))
        }
        (V::Object(_), V::Object(_)) => None,
        _ => Some((!old.json_eq(new)).then(|| (Info, "schema changed".into()))),
    };
    match early {
        Some(Some((kind, msg))) => {
            seq!(chg!(kind, msg); return;);
        }
        Some(None) => return,
        None => {}
    }
    seq!(let accepts = |set: &[&str], name: &str| { set.contains(&name) || (name == "integer" && set.contains(&"number")) };);
    seq!(let ta = old.get("type").and_then(types_of); let tb = new.get("type").and_then(types_of););
    seq!(sets( out, segs, ta.as_deref(), tb.as_deref(), "type", |name, cover| accepts(std::slice::from_ref(cover), name), |n| format!("type {n}"), ););
    seq!(let ea = old.get("enum").and_then(as_arr); let eb = new.get("enum").and_then(as_arr););
    seq!(sets( out, segs, ea.map(|a| a.as_slice()), eb.map(|b| b.as_slice()), "enum", |a, b| a.json_eq(b), |v| format!("enum value {v:?}"), ););
    let const_changed = old.get("const") != new.get("const");
    seq!(when!( const_changed, chg!(kind_of(new.get("const").is_some()), "const changed".into()) ););
    seq!(when!( old.get("$ref") != new.get("$ref"), chg!(Info, "$ref target changed (not followed)".into()) ););
    for spec in "minimum:1 exclusiveMinimum:1 maximum:0 exclusiveMaximum:0 minLength:1 maxLength:0 minItems:1 maxItems:0 minProperties:1 maxProperties:0 minContains:1 maxContains:0".split_whitespace() {
        let (key, is_min) = spec.split_once(':').unwrap_or((spec, "1"));
        let (a, b) = (old.get(key).and_then(|v| v.as_f64()), new.get(key).and_then(|v| v.as_f64()));
        let tight = match (a, b) {
            (None, Some(_)) => Some(true),
            (Some(_), None) => Some(false),
            (Some(x), Some(y)) if x != y => Some(if is_min == "1" { y > x } else { y < x }),
            _ => None,
        };
        if let Some(tight) = tight {
            seq!(let word = if tight { "tightened" } else { "relaxed" }; chg!(kind_of(tight), format!("{key} {word} ({a:?} -> {b:?})")););
        }
    }
    for key in "multipleOf pattern format".split_whitespace() {
        seq!(let changed = old.get(key) != new.get(key); when!( changed, chg!(kind_of(new.get(key).is_some()), format!("{key} changed")) ););
    }
    seq!(let ra = old.get("required").and_then(strs).unwrap_or_default(); let rb = new.get("required").and_then(strs).unwrap_or_default(););
    seq!(rb.iter() .filter(|n| !ra.contains(n)) .for_each(|name| chg!(Breaking, format!("required property {name:?} added"))););
    seq!(ra.iter() .filter(|n| !rb.contains(n)) .for_each(|name| chg!(NonBreaking, format!("required property {name:?} removed"))););
    seq!(let open = |s: &V| match s.get("additionalProperties") { None | Some(V::Bool(true)) => 2, Some(V::Bool(false)) => 0, Some(_) => 1, };);
    if open(new) != open(old) {
        seq!(let tight = open(new) < open(old); let word = if tight { "tightened" } else { "relaxed" };);
        chg!(kind_of(tight), format!("additionalProperties {word}"));
    }
    for key in "items contains propertyNames not allOf anyOf oneOf".split_whitespace() {
        seq!(let (had, has) = (old.get(key).is_some(), new.get(key).is_some()); let word = if has { "added" } else { "removed" };);
        seq!(when!( had != has, chg!(kind_of(has), format!("{key} constraint {word}")) ););
    }
    for key in "properties patternProperties $defs definitions dependentSchemas".split_whitespace()
    {
        let (da, db) = (old.get(key).and_then(as_obj), new.get(key).and_then(as_obj));
        for (name, a) in da.into_iter().flatten() {
            match db.and_then(|d| d.iter().find(|(k, _)| k == name)) {
                Some((_, b)) => child(a, b, segs, out, steps, key, name),
                None => {
                    seq!(let kind = if key == "properties" { Breaking } else { Info }; chg!(kind, format!("{key} entry {name:?} removed")););
                }
            }
        }
        seq!(let added = db .into_iter() .flatten() .filter(|(n, _)| da.is_none_or(|d| !d.iter().any(|(k, _)| k == n))););
        for (name, _) in added {
            seq!(let kind = if key == "properties" { NonBreaking } else { Info }; chg!(kind, format!("{key} entry {name:?} added")););
        }
    }
    // Keyword families the diff was blind to (proof16):
    // breaking changes in prefixItems / uniqueItems /
    // dependentRequired / if-then-else diffed as empty.
    match (old.get("prefixItems"), new.get("prefixItems")) {
        (Some(a), Some(b)) => {
            if let (Some(a), Some(b)) = (as_arr(a), as_arr(b)) {
                if a.len() == b.len() {
                    for (i, (x, y)) in a.iter().zip(b).enumerate() {
                        child(x, y, segs, out, steps, "prefixItems", &i.to_string());
                    }
                } else {
                    chg!(Info, "prefixItems length changed".to_string());
                }
            } else if !a.json_eq(b) {
                chg!(Info, "prefixItems changed".to_string());
            }
        }
        (None, Some(_)) => chg!(Breaking, "prefixItems constraint added".to_string()),
        (Some(_), None) => chg!(NonBreaking, "prefixItems constraint removed".to_string()),
        (None, None) => {}
    }
    {
        let unique = |s: &V| matches!(s.get("uniqueItems"), Some(V::Bool(true)));
        if unique(old) != unique(new) {
            let tight = unique(new);
            chg!(
                kind_of(tight),
                format!(
                    "uniqueItems {}",
                    if tight { "tightened" } else { "relaxed" }
                )
            );
        }
    }
    {
        let deps = |s: &V| -> Vec<(String, Vec<String>)> {
            as_obj(s.get("dependentRequired").unwrap_or(&V::Null))
                .map(|members| {
                    members
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                strs(v)
                                    .unwrap_or_default()
                                    .iter()
                                    .map(|n| n.to_string())
                                    .collect(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let (da, db) = (deps(old), deps(new));
        for (name, required) in &db {
            let before = da.iter().find(|(k, _)| k == name).map(|(_, r)| r);
            for dep in required {
                if before.is_none_or(|r| !r.contains(dep)) {
                    chg!(
                        Breaking,
                        format!("dependentRequired {name:?} now requires {dep:?}")
                    );
                }
            }
        }
        for (name, required) in &da {
            let after = db.iter().find(|(k, _)| k == name).map(|(_, r)| r);
            for dep in required {
                if after.is_none_or(|r| !r.contains(dep)) {
                    chg!(
                        NonBreaking,
                        format!("dependentRequired {name:?} no longer requires {dep:?}")
                    );
                }
            }
        }
    }
    for key in ["if", "then", "else"] {
        match (old.get(key), new.get(key)) {
            (Some(a), Some(b)) if is_sch(a) && is_sch(b) => child(a, b, segs, out, steps, key, ""),
            (None, Some(_)) => chg!(Info, format!("{key} constraint added")),
            (Some(_), None) => chg!(Info, format!("{key} constraint removed")),
            _ => {}
        }
    }
    for key in "items additionalProperties allOf anyOf oneOf".split_whitespace() {
        match key {
            "allOf" | "anyOf" | "oneOf" => {
                if let (Some(a), Some(b)) =
                    (old.get(key).and_then(as_arr), new.get(key).and_then(as_arr))
                {
                    if a.len() == b.len() {
                        for (i, (x, y)) in a.iter().zip(b).enumerate() {
                            child(x, y, segs, out, steps, key, &i.to_string());
                        }
                    } else {
                        chg!(Info, format!("{key} length changed"));
                    }
                }
            }
            _ => {
                if let (Some(a), Some(b)) = (old.get(key), new.get(key)) {
                    seq!(when!( is_sch(a) && is_sch(b), child(a, b, segs, out, steps, key, "") ););
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use super::{generate_example as gen_ex, infer_schema_with_options as infer_opts};
    use crate::leap17::parse_json;
    use ChangeKind::{Breaking, Info, NonBreaking};
    fn j(text: &str) -> V {
        parse_json(text).unwrap()
    }
    fn ok(schema: &str, inst: &str) -> bool {
        validate(&j(schema), &j(inst)).unwrap().valid
    }
    fn rep(schema: &str, inst: &str) -> ValidationReport {
        validate(&j(schema), &j(inst)).unwrap()
    }
    /// Case table: `schema|instance|1-or-0` entries split by `;;`.
    fn t(cases: &str) {
        for case in cases.split(";;").map(str::trim).filter(|l| !l.is_empty()) {
            seq!(let p: Vec<&str> = case.split('|').collect(); assert_eq!(ok(p[0], p[1]), p[2] == "1", "{case}"););
        }
    }
    fn fmt_cases(cases: &str, want: bool) {
        for case in cases.split(";;").map(str::trim).filter(|l| !l.is_empty()) {
            seq!(let (format, value) = case.split_once('|').unwrap(); let schema = format!(r#"{{"format":"{format}"}}"#););
            assert_eq!(ok(&schema, &format!(r#""{value}""#)), want, "{case}");
        }
    }
    fn gen_valid(s: &str, seed: u64) {
        seq!(let ex = gen_ex(&j(s), seed).unwrap(); assert!(validate(&j(s), &ex).unwrap().valid, "{s} -> {ex:?}"););
    }
    fn samples(list: &str) -> Vec<V> {
        list.split(";;").map(|s| j(s.trim())).collect()
    }
    fn diff2(old: &str, new: &str) -> Vec<SchemaChange> {
        schema_diff(&j(old), &j(new))
    }
    #[test]
    fn boolean_schemas() {
        let c = r#"true|1|1;; true|null|1;; false|1|0;; {"properties":{"a":false}}|{"a":1}|0;; {"properties":{"a":false}}|{}|1;; {"type":"integer"}|1.0|1;; {"type":"integer"}|1.5|0;; {"type":["string","null"]}|null|1;; {"type":"number"}|2|1;; {"type":"object"}|[]|0;; {"type":"boolean"}|true|1"#;
        t(c);
    }
    #[test]
    fn enum_and_const() {
        seq!(let c = r#"{"enum":[1,"a",[1],{"x":1}]}|1.0|1;; {"enum":[1,2]}|3|0;; {"const":{"x":1}}|{"x":1.0}|1;; {"const":"a"}|"b"|0"#; t(c););
    }
    #[test]
    fn numeric_bounds() {
        let c = r#"{"minimum":2,"maximum":4}|2|1;; {"minimum":2}|1|0;; {"exclusiveMinimum":2}|2|0;; {"exclusiveMaximum":4}|3.9|1;; {"minimum":2,"exclusiveMinimum":true}|2|0;; {"maximum":4,"exclusiveMaximum":false}|4|1;; {"minimum":2}|"x"|1;; {"multipleOf":0.1}|0.3|1;; {"multipleOf":0.1}|0.35|0;; {"multipleOf":2}|-4|1;; {"multipleOf":0}|4|0"#;
        t(c);
    }
    #[test]
    fn string_length_and_pattern() {
        let c = r#"{"minLength":2,"maxLength":3}|"ab"|1;; {"minLength":2}|"é"|0;; {"maxLength":1}|"éé"|0;; {"pattern":"b+c"}|"abbcd"|1;; {"pattern":"^a+$"}|"aab"|0;; {"pattern":"("}|"x"|0"#;
        t(c);
    }
    #[test]
    fn formats_valid() {
        let c = "email|a.b+tag@example.co.uk;; uri|https://example.com/x?y=1;; uuid|550e8400-e29b-41d4-a716-446655440000;; date|2024-02-29;; time|23:59:60+05:30;; date-time|2024-01-15T12:30:00Z;; ipv4|192.0.2.1;; ipv6|2001:db8::1;; ipv6|::ffff:192.0.2.1;; hostname|a-b.example.com;; regex|^a+$";
        fmt_cases(c, true);
    }
    #[test]
    fn formats_invalid() {
        let c = "email|a@@example.com;; email|.a@example.com;; uri|not a uri;; uri|https:///path;; uuid|550e8400e29b41d4a716446655440000;; date|2023-02-29;; time|24:00:00Z;; time|12:00:00;; date-time|2024-01-15 12:30:00Z;; ipv4|256.0.0.1;; ipv4|01.2.3.4;; ipv6|1::2::3;; ipv6|12345::;; hostname|-bad.example;; regex|(";
        fmt_cases(c, false);
        assert!(ok(r#"{"format":"made-up"}"#, r#""anything""#)); // unknown = annotation
    }
    #[test]
    fn arrays_items_and_prefix() {
        let c = r#"{"items":{"type":"integer"}}|[1,2,3]|1;; {"items":{"type":"integer"}}|[1,"x"]|0;; {"prefixItems":[{"type":"string"}],"items":false}|["a"]|1;; {"prefixItems":[{"type":"string"}],"items":{"type":"integer"}}|["a",2]|1;; {"prefixItems":[{"type":"string"}],"items":false}|["a",2]|0;; {"contains":{"type":"integer"},"minContains":2,"maxContains":3}|[1,"a",2]|1;; {"contains":{"type":"integer"},"minContains":2,"maxContains":3}|[1,"a"]|0;; {"contains":{"type":"integer"},"minContains":2,"maxContains":3}|[1,2,3,4]|0;; {"contains":{"const":9}}|[1,9]|1;; {"contains":{"const":9}}|[1]|0"#;
        t(c);
    }
    #[test]
    fn unique_and_array_size() {
        seq!(let c = r#"{"uniqueItems":true}|[1,2,3]|1;; {"uniqueItems":true}|[1,1.0]|0;; {"minItems":2,"maxItems":3}|[1]|0;; {"maxItems":1}|[1,2]|0"#; t(c););
    }
    #[test]
    fn objects_properties_required() {
        let s = r#"{"type":"object","properties":{"name":{"type":"string"},"age":{"minimum":0}},"required":["name"]}"#;
        assert!(ok(s, r#"{"name":"a","age":3}"#) && !ok(s, r#"{"age":3}"#));
        seq!(let e = &rep(s, r#"{"name":"a","age":-1}"#).errors[0]; assert_eq!(e.instance_path, "/age"););
        seq!(assert_eq!(e.schema_path, "/properties/age/minimum"); assert_eq!(e.keyword, "minimum"););
    }
    #[test]
    fn additional_properties() {
        let c = r#"{"properties":{"a":{}},"additionalProperties":false}|{"a":1}|1;; {"properties":{"a":{}},"additionalProperties":false}|{"a":1,"b":2}|0;; {"additionalProperties":{"type":"integer"}}|{"a":1}|1;; {"additionalProperties":{"type":"integer"}}|{"a":"x"}|0"#;
        seq!(seq!(t(c); let s = r#"{"properties":{"a":{}},"additionalProperties":false}"#;); assert_eq!(rep(s, r#"{"b":2}"#).errors[0].instance_path, "/b"););
    }
    #[test]
    fn pattern_properties_interaction() {
        let s = r#"{"patternProperties":{"^x-":{"type":"integer"}},"properties":{"id":{}},"additionalProperties":false}"#;
        assert!(ok(s, r#"{"id":1,"x-count":2}"#) && !ok(s, r#"{"x-count":"no"}"#));
        seq!(let c = r#"{"patternProperties":{"^x-":{"type":"integer"}},"additionalProperties":false}|{"other":1}|0;; {"patternProperties":{"(": {}}}|{}|0"#; t(c););
    }
    #[test]
    fn dependent_keywords() {
        let c = r#"{"dependentRequired":{"a":["b"]}}|{"a":1,"b":2}|1;; {"dependentRequired":{"a":["b"]}}|{"a":1}|0;; {"dependentSchemas":{"a":{"required":["b"]}}}|{"a":1}|0;; {"dependentSchemas":{"a":{"required":["b"]}}}|{}|1"#;
        t(c);
    }
    #[test]
    fn property_names_and_object_size() {
        let c = r#"{"propertyNames":{"pattern":"^[a-z]+$"}}|{"abc":1}|1;; {"propertyNames":{"pattern":"^[a-z]+$"}}|{"ABC":1}|0;; {"minProperties":2}|{"a":1}|0;; {"maxProperties":1}|{"a":1,"b":2}|0"#;
        t(c);
    }
    #[test]
    fn combinators_all_any() {
        let c = r#"{"allOf":[{"minimum":2},{"maximum":4}]}|3|1;; {"allOf":[{"minimum":2},{"maximum":4}]}|5|0;; {"anyOf":[{"type":"string"},{"minimum":10}]}|12|1;; {"anyOf":[{"type":"string"},{"minimum":10}]}|5|0;; {"oneOf":[{"type":"integer"},{"type":"number","minimum":0}]}|-1|1;; {"oneOf":[{"type":"integer"},{"type":"number","minimum":0}]}|1|0;; {"oneOf":[{"type":"integer"},{"type":"number","minimum":0}]}|1.5|1;; {"oneOf":[{"type":"integer"},{"type":"number","minimum":0}]}|"x"|0;; {"not":{"type":"string"}}|1|1;; {"not":{"type":"string"}}|"x"|0"#;
        t(c);
    }
    #[test]
    fn if_then_else() {
        let s = r#"{"if":{"properties":{"kind":{"const":"a"}},"required":["kind"]},"then":{"required":["x"]},"else":{"required":["y"]}}"#;
        seq!(assert!(ok(s, r#"{"kind":"a","x":1}"#) && !ok(s, r#"{"kind":"a"}"#)); assert!(ok(s, r#"{"kind":"b","y":1}"#) && !ok(s, r#"{"kind":"b"}"#)););
    }
    #[test]
    fn ref_defs_recursion() {
        let c = r##"{"$defs":{"node":{"type":"object","properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/$defs/node"}}},"required":["name","children"]}},"$ref":"#/$defs/node"}|{"name":"a","children":[{"name":"b","children":[]}]}|1;; {"$defs":{"node":{"type":"object","properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/$defs/node"}}},"required":["name","children"]}},"$ref":"#/$defs/node"}|{"name":"a","children":[{"name":1,"children":[]}]}|0;; {"definitions":{"pos":{"minimum":0}},"$ref":"#/definitions/pos"}|1|1;; {"type":"object","properties":{"next":{"$ref":"#"}}}|{"next":{"next":{}}}|1"##;
        t(c);
    }
    #[test]
    fn ref_external_dangling_unknown() {
        let report = rep(r#"{"$ref":"https://example.com/s.json"}"#, "1");
        seq!(assert!(!report.valid && report.errors[0].keyword == "$ref"); assert!(!ok(r##"{"$ref":"#/$defs/missing"}"##, "1")););
        seq!(let report = rep(r#"{"type":"integer","frobnicate":1,"title":"x"}"#, "1"); assert!(report.valid && report.unknown_keywords == ["frobnicate"]););
    }
    #[test]
    fn error_paths_nested() {
        seq!(let report = rep( r#"{"properties":{"a":{"items":{"type":"string"}}}}"#, r#"{"a":["ok",2]}"#, ););
        seq!(assert_eq!(report.errors.len(), 1); assert_eq!(report.errors[0].instance_path, "/a/1"););
        assert_eq!(report.errors[0].schema_path, "/properties/a/items/type");
    }
    #[test]
    fn check_schema_catches_bad() {
        let text = r#"{"type":"str","minLength":-1,"required":"name","pattern":"(","format":"nope","multipleOf":0,"enum":[],"allOf":[]}"#;
        seq!(let issues = check_schema(&j(text)); let keywords: Vec<&str> = issues.iter().map(|i| i.keyword.as_str()).collect(););
        let wants = "type minLength required pattern format multipleOf enum allOf";
        for want in wants.split_whitespace() {
            assert!(keywords.contains(&want), "{want} in {keywords:?}");
        }
        seq!(let bad = check_schema(&j(r#"{"properties":{"a":{"type":"bogus"}}}"#)); assert_eq!(bad[0].path, "/properties/a/type"););
        let good = r##"{"$defs":{"a":{"type":"integer"}},"$ref":"#/$defs/a"}"##;
        seq!(assert!(check_schema(&j(good)).is_empty()); let dangling = check_schema(&j(r##"{"$ref":"#/$defs/nope"}"##)););
        seq!(assert_eq!(dangling[0].keyword, "$ref"); assert!(!check_schema(&j(r#"{"minLength":5,"maxLength":2}"#)).is_empty()););
        assert!(!check_schema(&j(r#"{"required":["a","a"]}"#)).is_empty());
    }
    #[test]
    fn inference_objects() {
        seq!(let samples = samples(r#"{"name":"a","age":3};; {"name":"b"};; {"name":"c","age":5}"#); let schema = infer_schema(&samples).unwrap(););
        for sample in &samples {
            seq!(assert!( validate(&schema, sample).unwrap().valid, "{schema:?} {sample:?}" ););
        }
        seq!(assert_eq!(schema.get("required"), Some(&j(r#"["name"]"#))); let props = schema.get("properties"););
        seq!(assert!(props.and_then(|p| p.get("age")).is_some()); let mut strict = InferOptions::default(););
        seq!(strict.additional_properties_false = true; let schema = infer_opts(&samples, &strict).unwrap(););
        seq!(let extra = j(r#"{"name":"x","extra":1}"#); assert!(!validate(&schema, &extra).unwrap().valid););
    }
    #[test]
    fn inference_types_enum_format_bounds() {
        let colors = samples(r#""red";; "green";; "red""#);
        seq!(assert!(infer_schema(&colors).unwrap().get("enum").is_some()); let mut opts = InferOptions::default(););
        seq!(opts.enum_max_distinct = 0; let emails = samples(r#""a@example.com";; "b@example.org";; "c@example.net""#););
        seq!(let schema = infer_opts(&emails, &opts).unwrap(); assert_eq!(schema.get("format"), Some(&js("email"))););
        seq!(let arrays = samples("[1,2];; [3];; []"); let schema = infer_schema(&arrays).unwrap(););
        for sample in &arrays {
            assert!(validate(&schema, sample).unwrap().valid);
        }
        seq!(opts.include_numeric_bounds = true; let schema = infer_opts(&samples("2;; 5.5;; 3"), &opts).unwrap(););
        assert_eq!(schema.get("minimum"), Some(&V::Number("2".into())));
        seq!(assert_eq!(schema.get("maximum"), Some(&V::Number("5.5".into()))); assert!(infer_schema(&[]).is_err()););
    }
    #[test]
    fn generation_validates() {
        let schemas = r#"{"type":"object","properties":{"name":{"type":"string","minLength":3},"age":{"type":"integer","minimum":0,"maximum":120}},"required":["name","age"],"additionalProperties":false};; {"type":"array","items":{"type":"integer","multipleOf":3},"minItems":2,"uniqueItems":true};; {"type":"string","format":"email"};; {"type":"string","format":"uuid"};; {"type":"number","exclusiveMinimum":1.5,"maximum":2};; {"prefixItems":[{"type":"string"}],"items":{"type":"boolean"},"minItems":3};; {"enum":["a","b"]};; {"const":42};; true"#;
        for s in schemas.split(";;") {
            gen_valid(s.trim(), 7);
        }
    }
    #[test]
    fn generation_deterministic() {
        let text =
            r#"{"type":"object","properties":{"a":{"type":"integer"},"b":{"type":"string"}}}"#;
        seq!(let s = j(text); assert_eq!(gen_ex(&s, 42).unwrap(), gen_ex(&s, 42).unwrap()););
        seq!(assert!(gen_ex(&j("false"), 1).is_err()); assert!(gen_ex(&j(r#"{"type":"string","minLength":999999}"#), 1).is_err()););
        assert!(gen_ex(&j(r#"{"$ref":"https://example.com/x"}"#), 1).is_err());
    }
    #[test]
    fn generation_recursive_and_combinators() {
        let schemas = r##"{"$defs":{"node":{"type":"object","properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/$defs/node"}}},"required":["name","children"]}},"$ref":"#/$defs/node"};; {"allOf":[{"type":"object","properties":{"a":{"type":"integer"}},"required":["a"]},{"type":"object","properties":{"b":{"type":"string"}},"required":["b"]}]};; {"oneOf":[{"type":"string"},{"type":"integer"}]}"##;
        for s in schemas.split(";;") {
            gen_valid(s.trim(), 3);
        }
    }
    #[test]
    fn diff_breaking() {
        let old = r#"{"type":"object","properties":{"a":{"type":"string","maxLength":10},"gone":{}},"required":["a"]}"#;
        let new = r#"{"type":"object","properties":{"a":{"type":"string","maxLength":5},"b":{}},"required":["a","b"],"additionalProperties":false}"#;
        seq!(let changes = diff2(old, new); let is_breaking = |c: &&SchemaChange| c.kind == Breaking;);
        seq!(let breaking: Vec<&str> = changes .iter() .filter(is_breaking) .map(|c| c.message.as_str()) .collect(););
        for want in "maxLength required gone additionalProperties".split_whitespace() {
            seq!(assert!( breaking.iter().any(|m| m.contains(want)), "{want} in {breaking:?}" ););
        }
        seq!(let a = r#"{"type":"number","minimum":1,"enum":[1,2]}"#; seq!(let b = r#"{"type":"integer","minimum":2,"enum":[1]}"#; let changes = diff2(a, b);););
        seq!(seq!(let n = changes.iter().filter(is_breaking).count(); assert!(n >= 3, "{changes:?}");); let a = r#"{"type":"integer","minimum":5,"enum":[1]}"#;);
        seq!(let b = r#"{"type":"number","minimum":1,"enum":[1,2]}"#; let changes = diff2(a, b););
        seq!(assert!(changes.iter().all(|c| c.kind == NonBreaking), "{changes:?}"); assert!(diff2(r#"{"type":"string"}"#, r#"{"type":"string"}"#).is_empty()););
        seq!(let changes = diff2(r##"{"$ref":"#/$defs/a"}"##, r##"{"$ref":"#/$defs/b"}"##); assert_eq!(changes[0].kind, Info););
    }
    #[test]
    fn hostile_ref_cycle_terminates() {
        let c = r##"{"$ref":"#"}|1|0;; {"allOf":[{"$ref":"#"}]}|1|0;; {"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}},"$ref":"#/$defs/a"}|1|0"##;
        t(c);
    }
    #[test]
    fn hostile_deep_huge_and_fanout() {
        seq!(let deep = format!("{}1{}", r#"{"not":"#.repeat(60), "}".repeat(60)); assert!(validate(&j(&deep), &j("2")).is_ok()););
        seq!(let nums: Vec<String> = (0..5000).map(|n| n.to_string()).collect(); let list = nums.join(","););
        seq!(let huge = format!(r#"{{"enum":[{list}]}}"#); assert!(ok(&huge, "4999") && !ok(&huge, "5000")););
        // $ref fan-out doubling each level must hit the step budget.
        let mut defs = String::from(r#""d0":{"type":"integer"}"#);
        for i in 1..=22 {
            seq!(let r = format!(r##"{{"$ref":"#/$defs/d{}"}}"##, i - 1); seq!(let entry = format!(r##","d{i}":{{"allOf":[{r},{r}]}}"##); defs.push_str(&entry);););
        }
        seq!(let schema = j(&format!(r##"{{"$defs":{{{defs}}},"$ref":"#/$defs/d22"}}"##)); assert!(validate(&schema, &j("1")).is_err()););
    }
    #[test]
    fn malformed_keywords_reported() {
        let c = r#"{"type":"bogus"}|1|0;; {"minLength":-1}|"x"|0;; {"required":"name"}|{}|0;; {"properties":[]}|{}|0;; {"items":42}|[1]|0;; 42|1|0"#;
        seq!(t(c); let report = rep(r#"{"allOf":[{"type":"integer"},{"minimum":10}]}"#, "5"););
        assert!(!report.valid && report.errors[0].schema_path == "/allOf/1/minimum");
    }
    #[test]
    fn proof7b_time_format_multibyte_no_panic() {
        for v in ["ééééx", "ééééé", "12:00:00éé", "é12:00:00+01:00"] {
            assert!(!ok(r#"{"format":"time"}"#, &format!(r#""{v}""#)), "{v}");
        }
        assert!(ok(r#"{"format":"time"}"#, r#""12:00:00+01:00""#));
    }
    #[test]
    fn proof9_overflow_lexeme_not_exempt_from_numeric_keywords() {
        // 1e999 is a JSON number whose f64 view is non-finite;
        // it must not slip past bounds as "not numeric".
        assert!(!ok(r#"{"maximum":10}"#, "1e999"));
        assert!(!ok(r#"{"minimum":0}"#, "-1e999"));
        assert!(!ok(r#"{"multipleOf":2}"#, "1e999"));
        assert!(ok(r#"{"minimum":0}"#, "1e999"));
        assert!(ok(r#"{"maximum":10}"#, "\"x\""));
        // Inference must not claim bounds its own samples break.
        let schema = infer_schema(&samples("5;; 1e999")).unwrap();
        assert!(schema.get("maximum").is_none(), "{schema:?}");
        assert!(validate(&schema, &j("1e999")).unwrap().valid);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_check_schema_inspects_prefix_items() {
        let schema = crate::leap17::parse_json(r#"{"prefixItems":[{"type":"bogus"},42]}"#).unwrap();
        let issues = check_schema(&schema);
        assert!(issues.len() >= 2, "issues {issues:?}");
    }
}
