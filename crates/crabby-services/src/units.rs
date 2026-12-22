//! Systemd unit depth beyond `.service`: unit kinds, template
//! instances, user-scope search paths, dependency-graph analysis,
//! timer calendar/timespan math, and a journal-tail plan/parser.
//!
//! Everything here is pure and read-only. Nothing executes
//! `systemctl`/`journalctl`: [`journal_tail_plan`] only builds the
//! argument vector a caller may run after its own confirmation, and
//! the graph/calendar functions only analyse unit files already read.
//! Calendar math is UTC; systemd `OnCalendar` is normally local time
//! and this crate has no timezone database, so results are labelled
//! UTC and must not be presented as local wall-clock elapses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

use crate::bundle::sanitize_text;
use crate::unitfiles::{redact_exec, UnitFile};
use crate::validate_service_id;

// ---------- unit names / kinds ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitKind {
    Service,
    Socket,
    Timer,
    Path,
    Mount,
    Automount,
    Target,
    Slice,
    Scope,
    Device,
    Swap,
    Unknown,
}

impl UnitKind {
    pub fn suffix(self) -> &'static str {
        match self {
            UnitKind::Service => "service",
            UnitKind::Socket => "socket",
            UnitKind::Timer => "timer",
            UnitKind::Path => "path",
            UnitKind::Mount => "mount",
            UnitKind::Automount => "automount",
            UnitKind::Target => "target",
            UnitKind::Slice => "slice",
            UnitKind::Scope => "scope",
            UnitKind::Device => "device",
            UnitKind::Swap => "swap",
            UnitKind::Unknown => "",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            UnitKind::Service => "Service",
            UnitKind::Socket => "Socket",
            UnitKind::Timer => "Timer",
            UnitKind::Path => "Path",
            UnitKind::Mount => "Mount",
            UnitKind::Automount => "Automount",
            UnitKind::Target => "Target",
            UnitKind::Slice => "Slice",
            UnitKind::Scope => "Scope",
            UnitKind::Device => "Device",
            UnitKind::Swap => "Swap",
            UnitKind::Unknown => "Unknown",
        }
    }
    /// Kinds whose unit files this crate parses in depth.
    pub fn is_parsed_file_kind(self) -> bool {
        matches!(
            self,
            UnitKind::Service | UnitKind::Socket | UnitKind::Timer | UnitKind::Path
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitName {
    pub id: String,
    /// Name before the suffix, e.g. `sshd`, `getty@tty1`, `getty@`.
    pub stem: String,
    pub kind: UnitKind,
    /// `getty` for `getty@tty1.service` / `getty@.service`.
    pub template: Option<String>,
    /// `tty1` for an instance; `None` for plain units and templates.
    pub instance: Option<String>,
    pub is_template: bool,
}

pub fn parse_unit_name(id: &str) -> Result<UnitName, String> {
    validate_service_id(id)?;
    let (stem, suffix) = id
        .rsplit_once('.')
        .ok_or_else(|| format!("unit name {id:?} has no .<kind> suffix"))?;
    if stem.is_empty() || suffix.is_empty() {
        return Err(format!("unit name {id:?} has an empty stem or suffix"));
    }
    let kind = match suffix {
        "service" => UnitKind::Service,
        "socket" => UnitKind::Socket,
        "timer" => UnitKind::Timer,
        "path" => UnitKind::Path,
        "mount" => UnitKind::Mount,
        "automount" => UnitKind::Automount,
        "target" => UnitKind::Target,
        "slice" => UnitKind::Slice,
        "scope" => UnitKind::Scope,
        "device" => UnitKind::Device,
        "swap" => UnitKind::Swap,
        _ => UnitKind::Unknown,
    };
    let (template, instance, is_template) = match stem.split_once('@') {
        Some((tpl, "")) => {
            if tpl.is_empty() {
                return Err(format!("unit name {id:?} has an empty template name"));
            }
            (Some(tpl.to_string()), None, true)
        }
        Some((tpl, inst)) => {
            if tpl.is_empty() || inst.contains('@') {
                return Err(format!("unit name {id:?} is not a valid instance name"));
            }
            (Some(tpl.to_string()), Some(inst.to_string()), false)
        }
        None => (None, None, false),
    };
    Ok(UnitName {
        id: id.to_string(),
        stem: stem.to_string(),
        kind,
        template,
        instance,
        is_template,
    })
}

/// Validate a template instance string before it is spliced into a
/// unit name or unit-file text. Refuses path separators, `..`,
/// specifier `%`, controls and shell metacharacters.
pub fn validate_instance(instance: &str) -> Result<(), String> {
    if instance.is_empty() || instance.len() > 128 {
        return Err("instance name is empty or too long".into());
    }
    if instance.contains("..")
        || !instance
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !instance
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        || !instance
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '\\'))
    {
        return Err(format!("refusing suspicious instance name {instance:?}"));
    }
    // The %I form is the \xHH-decoded instance: escapes must not
    // smuggle whitespace, '=', '/', quotes or other metacharacters
    // past the check above into generated unit text. Check the
    // raw decoded form: sanitising first would silently delete
    // a decoded NUL/control and bless the remainder.
    let unescaped = unescape_instance_raw(instance);
    if unescaped.is_empty()
        || unescaped.contains("..")
        || !unescaped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!(
            "refusing instance name {instance:?}: decoded form {unescaped:?} is not a plain instance"
        ));
    }
    Ok(())
}

/// Raw `\xHH` decoding without sanitising (validation use).
fn unescape_instance_raw(instance: &str) -> String {
    let b = instance.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1] == b'x'
            && (b[i + 2] as char).is_ascii_hexdigit()
            && (b[i + 3] as char).is_ascii_hexdigit()
        {
            let v = u8::from_str_radix(&instance[i + 2..i + 4], 16).unwrap_or(b'?');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode systemd `\xHH` escapes in an instance name (`%I` semantics).
pub fn unescape_instance(instance: &str) -> String {
    let b = instance.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1] == b'x'
            && (b[i + 2] as char).is_ascii_hexdigit()
            && (b[i + 3] as char).is_ascii_hexdigit()
        {
            let v = u8::from_str_radix(&instance[i + 2..i + 4], 16).unwrap_or(b'?');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    sanitize_text(&String::from_utf8_lossy(&out), 256)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstantiatedUnit {
    pub id: String,
    pub text: String,
    /// Specifiers left unexpanded because they need runtime context
    /// this crate does not have (e.g. `%H` hostname, `%u` user).
    pub unexpanded: Vec<String>,
}

/// Expand a template unit (`foo@.service`) for one instance: unit id
/// plus `%i`/`%I`/`%p`/`%n`/`%N`/`%%` specifiers in the file text.
/// Plan/preview only — nothing is written or started.
pub fn instantiate_template(
    template_id: &str,
    instance: &str,
    text: &str,
) -> Result<InstantiatedUnit, String> {
    let name = parse_unit_name(template_id)?;
    if !name.is_template {
        return Err(format!(
            "{template_id:?} is not a template unit (foo@.service)"
        ));
    }
    validate_instance(instance)?;
    let tpl = name.template.clone().unwrap_or_default();
    let id = format!("{tpl}@{instance}.{}", name.kind.suffix());
    validate_service_id(&id)?;
    let stem = format!("{tpl}@{instance}");
    let unescaped = unescape_instance(instance);
    // Cap the pre-allocation too: output over the cap is refused
    // below, so reserving the full hostile input size is waste.
    let mut out = String::with_capacity(text.len().min(512 * 1024));
    let mut unexpanded: BTreeSet<String> = BTreeSet::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            if out.len() > 512 * 1024 {
                return Err("instantiated unit text exceeds the size cap".into());
            }
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('i') => out.push_str(instance),
            Some('I') => out.push_str(&unescaped),
            Some('p') => out.push_str(&tpl),
            Some('n') => out.push_str(&id),
            Some('N') => out.push_str(&stem),
            Some(other) => {
                unexpanded.insert(format!("%{other}"));
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
        if out.len() > 512 * 1024 {
            return Err("instantiated unit text exceeds the size cap".into());
        }
    }
    Ok(InstantiatedUnit {
        id,
        text: out,
        unexpanded: unexpanded.into_iter().collect(),
    })
}

// ---------- scopes / search paths ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitScope {
    System,
    User,
}

impl UnitScope {
    pub fn label(self) -> &'static str {
        match self {
            UnitScope::System => "system",
            UnitScope::User => "user",
        }
    }
    /// `systemctl` flag for this scope (`--user` or nothing).
    pub fn systemctl_args(self) -> &'static [&'static str] {
        match self {
            UnitScope::System => &[],
            UnitScope::User => &["--user"],
        }
    }
}

/// User-unit search path in systemd precedence order, built purely
/// from the supplied environment values so it is fixture-testable.
/// Non-absolute values are ignored (systemd ignores them too).
pub fn user_unit_dirs(
    home: Option<&str>,
    xdg_config_home: Option<&str>,
    xdg_data_home: Option<&str>,
    xdg_runtime_dir: Option<&str>,
) -> Vec<PathBuf> {
    let abs = |v: Option<&str>| -> Option<PathBuf> {
        v.filter(|v| v.len() <= 4096)
            .map(PathBuf::from)
            .filter(|p| {
                p.is_absolute() && !p.components().any(|c| c == std::path::Component::ParentDir)
            })
    };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(cfg) = abs(xdg_config_home) {
        push(cfg.join("systemd/user"));
    } else if let Some(h) = abs(home) {
        push(h.join(".config/systemd/user"));
    }
    push(PathBuf::from("/etc/systemd/user"));
    if let Some(run) = abs(xdg_runtime_dir) {
        push(run.join("systemd/user"));
    }
    if let Some(data) = abs(xdg_data_home) {
        push(data.join("systemd/user"));
    } else if let Some(h) = abs(home) {
        push(h.join(".local/share/systemd/user"));
    }
    push(PathBuf::from("/usr/local/lib/systemd/user"));
    push(PathBuf::from("/usr/lib/systemd/user"));
    out
}

/// User-unit dirs from the live environment.
pub fn user_unit_dirs_from_env() -> Vec<PathBuf> {
    let get = |k: &str| std::env::var(k).ok();
    user_unit_dirs(
        get("HOME").as_deref(),
        get("XDG_CONFIG_HOME").as_deref(),
        get("XDG_DATA_HOME").as_deref(),
        get("XDG_RUNTIME_DIR").as_deref(),
    )
}

// ---------- dependency graph ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphReport {
    /// Dependencies named by a unit but absent from the set.
    /// `(unit, missing)`; targets/slices are still reported so the
    /// caller can label them, never silently dropped.
    pub missing: Vec<(String, String)>,
    /// Ordering/requirement cycles, each a path back to its start.
    pub cycles: Vec<Vec<String>>,
    /// Conflict pairs where both sides are present.
    pub conflicts: Vec<(String, String)>,
    /// Deterministic start order honouring `After=` among present
    /// units; empty when a cycle makes an order impossible.
    pub start_order: Vec<String>,
    /// Reverse dependencies: unit -> units that require/want it.
    pub wanted_by_units: BTreeMap<String, Vec<String>>,
}

pub fn analyse_graph(units: &[UnitFile]) -> GraphReport {
    // Duplicate ids: first definition wins (systemd precedence).
    // Analysing both would double-count edges and let the later
    // copy silently overwrite the earlier one's dependencies.
    let mut seen_ids: HashSet<&str> = HashSet::new();
    let units: Vec<&UnitFile> = units
        .iter()
        .filter(|u| seen_ids.insert(u.id.as_str()))
        .collect();
    let units: &[&UnitFile] = &units;
    let present: HashSet<&str> = units.iter().map(|u| u.id.as_str()).collect();
    let mut report = GraphReport::default();
    let mut seen_missing: BTreeSet<(String, String)> = BTreeSet::new();
    for u in units {
        for dep in u
            .requires
            .iter()
            .chain(u.wants.iter())
            .chain(u.after.iter())
            .chain(u.before.iter())
        {
            if !present.contains(dep.as_str()) && seen_missing.insert((u.id.clone(), dep.clone())) {
                report.missing.push((u.id.clone(), dep.clone()));
            }
        }
        for dep in u.requires.iter().chain(u.wants.iter()) {
            if present.contains(dep.as_str()) {
                report
                    .wanted_by_units
                    .entry(dep.clone())
                    .or_default()
                    .push(u.id.clone());
            }
        }
        for c in &u.conflicts {
            if present.contains(c.as_str()) {
                // Conflicts= is asymmetric in unit files; report
                // the normalised pair whichever side declares it
                // (the old u.id <= c guard dropped b->a pairs).
                let pair = if u.id.as_str() < c.as_str() {
                    (u.id.clone(), c.clone())
                } else {
                    (c.clone(), u.id.clone())
                };
                if !report.conflicts.contains(&pair) {
                    report.conflicts.push(pair);
                }
            }
        }
    }
    report.missing.sort();
    report.conflicts.sort();
    report.conflicts.dedup();
    for v in report.wanted_by_units.values_mut() {
        v.sort();
        v.dedup();
    }

    // Cycle detection over ordering edges (unit -> prerequisite):
    // After/Requires name prerequisites directly; `a Before=b`
    // makes `a` a prerequisite of `b`. Omitting Before (or self
    // edges) reported cyclic sets as orderable.
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for u in units {
        let mut deps: Vec<&str> = u
            .after
            .iter()
            .chain(u.requires.iter())
            .map(String::as_str)
            .filter(|d| present.contains(d))
            .collect();
        deps.sort();
        deps.dedup();
        edges.insert(u.id.as_str(), deps);
    }
    for u in units {
        for dep in &u.before {
            if present.contains(dep.as_str()) {
                edges.entry(dep.as_str()).or_default().push(u.id.as_str());
            }
        }
    }
    for deps in edges.values_mut() {
        deps.sort();
        deps.dedup();
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: HashMap<&str, Mark> = HashMap::new();
    let mut seen_cycles: HashSet<Vec<String>> = HashSet::new();
    let mut ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    // Iterative DFS: deep chains must not overflow the call stack,
    // and cycle extraction uses a position map, not a linear scan.
    for &root in &ids {
        if marks.contains_key(root) {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(root, 0)];
        let mut pos: HashMap<&str, usize> = HashMap::new();
        pos.insert(root, 0);
        marks.insert(root, Mark::Visiting);
        while let Some(&(node, idx)) = stack.last() {
            let deps = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if idx < deps.len() {
                stack.last_mut().expect("stack non-empty").1 += 1;
                let dep = deps[idx];
                match marks.get(dep) {
                    Some(Mark::Visiting) => {
                        if let Some(&p) = pos.get(dep) {
                            let mut cycle: Vec<String> =
                                stack[p..].iter().map(|(n, _)| n.to_string()).collect();
                            cycle.push(dep.to_string());
                            if report.cycles.len() < 64 && seen_cycles.insert(cycle.clone()) {
                                report.cycles.push(cycle);
                            }
                        }
                    }
                    Some(Mark::Done) => {}
                    None => {
                        pos.insert(dep, stack.len());
                        marks.insert(dep, Mark::Visiting);
                        stack.push((dep, 0));
                    }
                }
            } else {
                stack.pop();
                pos.remove(node);
                marks.insert(node, Mark::Done);
            }
        }
    }

    if report.cycles.is_empty() {
        // Kahn topological order over After edges only (ordering),
        // lexicographic tie-break for determinism.
        let mut indeg: BTreeMap<&str, usize> = ids.iter().map(|id| (*id, 0)).collect();
        let mut followers: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut kahn_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
        for u in units {
            for dep in &u.after {
                if present.contains(dep.as_str()) {
                    kahn_edges.insert((dep.as_str(), u.id.as_str()));
                }
            }
            for dep in &u.before {
                if present.contains(dep.as_str()) {
                    kahn_edges.insert((u.id.as_str(), dep.as_str()));
                }
            }
        }
        for (from, to) in kahn_edges {
            followers.entry(from).or_default().push(to);
            *indeg.entry(to).or_default() += 1;
        }
        let mut ready: BTreeSet<&str> = indeg
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut order: Vec<String> = Vec::new();
        while let Some(next) = ready.iter().next().copied() {
            ready.remove(next);
            order.push(next.to_string());
            if let Some(fs) = followers.get(next) {
                for f in fs {
                    if let Some(d) = indeg.get_mut(f) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            ready.insert(f);
                        }
                    }
                }
            }
        }
        if order.len() == ids.len() {
            report.start_order = order;
        }
    }
    report
}

// ---------- systemd timespans ----------

/// Parse a systemd time span (`2h 30min`, `15s`, `1w`, bare number =
/// seconds, `infinity`) into microseconds. `None` for garbage,
/// negatives or overflow.
pub fn parse_timespan_us(text: &str) -> Option<u128> {
    // Exact spelling, ASCII-space separators only: Unicode
    // trim/split repaired NBSP-glued spans and INFINITY
    // case-folded into the sentinel (proof166).
    let t = text;
    if t == "infinity" {
        return Some(u128::MAX);
    }
    if t.starts_with(' ') || t.ends_with(' ') {
        return None;
    }
    if t.is_empty() || t.starts_with('-') {
        return None;
    }
    const UNITS: &[(&str, u128)] = &[
        ("usec", 1),
        ("us", 1),
        ("msec", 1_000),
        ("ms", 1_000),
        ("seconds", 1_000_000),
        ("second", 1_000_000),
        ("sec", 1_000_000),
        ("s", 1_000_000),
        ("minutes", 60_000_000),
        ("minute", 60_000_000),
        ("min", 60_000_000),
        ("m", 60_000_000),
        ("hours", 3_600_000_000),
        ("hour", 3_600_000_000),
        ("hr", 3_600_000_000),
        ("h", 3_600_000_000),
        ("days", 86_400_000_000),
        ("day", 86_400_000_000),
        ("d", 86_400_000_000),
        ("weeks", 604_800_000_000),
        ("week", 604_800_000_000),
        ("w", 604_800_000_000),
        // systemd defines month = 30.44d, year = 365.25d.
        ("months", 2_630_016_000_000),
        ("month", 2_630_016_000_000),
        ("M", 2_630_016_000_000),
        ("years", 31_557_600_000_000),
        ("year", 31_557_600_000_000),
        ("y", 31_557_600_000_000),
    ];
    let mut total: u128 = 0;
    let mut rest = t;
    let mut any = false;
    while !rest.trim_matches(' ').is_empty() {
        rest = rest.trim_start_matches(' ');
        let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        let value: u128 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        // Longest unit match wins; a bare trailing number is seconds.
        let unit = UNITS
            .iter()
            .filter(|(name, _)| rest.starts_with(name))
            .max_by_key(|(name, _)| name.len());
        let mult = match unit {
            Some((name, mult)) => {
                rest = &rest[name.len()..];
                *mult
            }
            None if rest.trim_matches(' ').is_empty() => 1_000_000,
            None => return None,
        };
        total = total.checked_add(value.checked_mul(mult)?)?;
        any = true;
    }
    // u128::MAX is the infinity sentinel; a finite span that
    // lands exactly on it must not read back as infinity.
    any.then_some(total).filter(|t| *t != u128::MAX)
}

pub fn format_timespan_us(us: u128) -> String {
    if us == u128::MAX {
        return "infinity".into();
    }
    if us == 0 {
        return "0s".into();
    }
    let mut rest = us;
    let mut parts: Vec<String> = Vec::new();
    for (name, size) in [
        ("w", 604_800_000_000u128),
        ("d", 86_400_000_000),
        ("h", 3_600_000_000),
        ("min", 60_000_000),
        ("s", 1_000_000),
        ("ms", 1_000),
        ("us", 1),
    ] {
        if rest >= size {
            parts.push(format!("{}{name}", rest / size));
            rest %= size;
        }
    }
    parts.join(" ")
}

// ---------- OnCalendar (UTC subset) ----------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y.clamp(0, 9999);
    let m = m.clamp(1, 12);
    let d = d.clamp(1, 31);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Clamp to year 0000..=9999 so hostile epochs cannot overflow.
    let z = z.clamp(-719_528, 2_932_896) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn expand_field(field: &str, lo: u32, hi: u32) -> Option<BTreeSet<u32>> {
    if field.len() > 4096 {
        return None;
    }
    // Canonical digits only (`+1` is not a spelling systemd
    // prints or accepts in a calendar field) and no duplicate
    // values: `01,01` / `00..02,01` is garbled evidence, not a
    // schedule to silently de-duplicate into a clean one.
    let num = |s: &str| -> Option<u32> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, num(s).filter(|v| *v > 0)?),
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once("..") {
            (num(a)?, num(b)?)
        } else {
            let v: u32 = num(range)?;
            (v, v)
        };
        if a < lo || b > hi || a > b {
            return None;
        }
        let mut v = a as u64;
        while v <= b as u64 {
            if !out.insert(v as u32) {
                return None;
            }
            v += step as u64;
            if out.len() > 4096 {
                return None;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarSpec {
    /// Weekdays Mon=0..Sun=6; `None` = every day.
    pub weekdays: Option<BTreeSet<u32>>,
    pub years: Option<BTreeSet<u32>>,
    pub months: BTreeSet<u32>,
    pub days: BTreeSet<u32>,
    pub hours: BTreeSet<u32>,
    pub minutes: BTreeSet<u32>,
    pub seconds: BTreeSet<u32>,
}

fn weekday_number(name: &str) -> Option<u32> {
    Some(match name {
        "Mon" => 0,
        "Tue" => 1,
        "Wed" => 2,
        "Thu" => 3,
        "Fri" => 4,
        "Sat" => 5,
        "Sun" => 6,
        _ => return None,
    })
}

fn parse_weekdays(field: &str) -> Option<BTreeSet<u32>> {
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        if let Some((a, b)) = part.split_once("..") {
            let (a, b) = (weekday_number(a)?, weekday_number(b)?);
            if a > b {
                return None;
            }
            for d in a..=b {
                if !out.insert(d) {
                    return None;
                }
            }
        } else if !out.insert(weekday_number(part)?) {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Parse the supported `OnCalendar` subset: aliases
/// (minutely/hourly/daily/weekly/monthly/quarterly/semiannually/
/// yearly), optional weekday list/range, `YYYY-MM-DD` with `*`,
/// lists, `a..b` ranges and `/step`, and `HH:MM[:SS]` likewise.
/// Timezone suffixes are refused rather than silently treated as UTC.
pub fn parse_on_calendar(spec: &str) -> Result<CalendarSpec, String> {
    if spec.len() > 512 {
        return Err("calendar spec is too long".into());
    }
    // ASCII-space token grammar only, no trim repair.
    if spec.starts_with(' ') || spec.ends_with(' ') {
        return Err("calendar spec is padded".into());
    }
    if spec.is_empty() {
        // An empty spec defaulted to daily midnight: a truncated
        // timer would silently gain a schedule.
        return Err("calendar spec is empty".into());
    }
    let alias = match spec {
        "minutely" => Some("*-*-* *:*:00"),
        "hourly" => Some("*-*-* *:00:00"),
        "daily" => Some("*-*-* 00:00:00"),
        "weekly" => Some("Mon *-*-* 00:00:00"),
        "monthly" => Some("*-*-01 00:00:00"),
        "quarterly" => Some("*-01,04,07,10-01 00:00:00"),
        "semiannually" => Some("*-01,07-01 00:00:00"),
        "yearly" | "annually" => Some("*-01-01 00:00:00"),
        _ => None,
    };
    let spec = alias.unwrap_or(spec);
    let mut weekdays = None;
    let mut date = None;
    let mut time = None;
    for token in spec.split(' ') {
        if token.is_empty() {
            return Err("calendar spec has empty token".into());
        }
        if token.contains(':') {
            if time.is_some() {
                return Err(format!("duplicate time in calendar spec {spec:?}"));
            }
            time = Some(token);
        } else if token.contains('-')
            && token
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '*')
        {
            if date.is_some() {
                return Err(format!("duplicate date in calendar spec {spec:?}"));
            }
            date = Some(token);
        } else if parse_weekdays(token).is_some() {
            if weekdays.is_some() {
                return Err(format!("duplicate weekday in calendar spec {spec:?}"));
            }
            weekdays = parse_weekdays(token);
        } else {
            return Err(format!(
                "unsupported calendar token {token:?} (timezone suffixes are not modelled; specs are UTC here)"
            ));
        }
    }
    let (years, months, days) = match date {
        Some(d) => {
            let f: Vec<&str> = d.split('-').collect();
            if f.len() != 3 {
                return Err(format!("calendar date {d:?} is not YYYY-MM-DD"));
            }
            let years = if f[0] == "*" {
                None
            } else {
                Some(expand_field(f[0], 1970, 9999).ok_or("bad calendar year field")?)
            };
            (
                years,
                expand_field(f[1], 1, 12).ok_or("bad calendar month field")?,
                expand_field(f[2], 1, 31).ok_or("bad calendar day field")?,
            )
        }
        None => (None, (1..=12).collect(), (1..=31).collect()),
    };
    let (hours, minutes, seconds) = match time {
        Some(t) => {
            let f: Vec<&str> = t.split(':').collect();
            if f.len() < 2 || f.len() > 3 {
                return Err(format!("calendar time {t:?} is not HH:MM[:SS]"));
            }
            (
                expand_field(f[0], 0, 23).ok_or("bad calendar hour field")?,
                expand_field(f[1], 0, 59).ok_or("bad calendar minute field")?,
                if f.len() == 3 {
                    expand_field(f[2], 0, 59).ok_or("bad calendar second field")?
                } else {
                    [0].into_iter().collect()
                },
            )
        }
        None => (
            [0].into_iter().collect(),
            [0].into_iter().collect(),
            [0].into_iter().collect(),
        ),
    };
    Ok(CalendarSpec {
        weekdays,
        years,
        months,
        days,
        hours,
        minutes,
        seconds,
    })
}

impl CalendarSpec {
    /// Next elapse strictly after `after_epoch_secs`, in UTC.
    /// Searches at most ~6 years of days; `None` if none matches
    /// (e.g. Feb 30, or a fixed past year).
    pub fn next_elapse_utc(&self, after_epoch_secs: i64) -> Option<i64> {
        // Refuse epochs outside the modelled year range instead of
        // overflowing day/candidate arithmetic.
        if !(-62_167_219_200..=253_402_300_799).contains(&after_epoch_secs) {
            return None;
        }
        let start_day = after_epoch_secs.div_euclid(86_400);
        // Sorted times-of-day, capped by expand_field sizes.
        let mut tods: Vec<i64> = Vec::new();
        for h in &self.hours {
            for m in &self.minutes {
                for s in &self.seconds {
                    tods.push(*h as i64 * 3600 + *m as i64 * 60 + *s as i64);
                    if tods.len() > 100_000 {
                        return None;
                    }
                }
            }
        }
        tods.sort_unstable();
        for offset in 0..(366 * 6) {
            let day = start_day.checked_add(offset)?;
            let (y, mo, d) = civil_from_days(day);
            if y < 1970 || y > 9999 {
                continue;
            }
            if let Some(years) = &self.years {
                if !years.contains(&(y as u32)) {
                    if years.iter().all(|yy| (*yy as i64) < y) {
                        return None;
                    }
                    continue;
                }
            }
            if !self.months.contains(&mo) || !self.days.contains(&d) {
                continue;
            }
            if let Some(wd) = &self.weekdays {
                let weekday = (day + 3).rem_euclid(7) as u32; // Mon=0; epoch day was Thu
                if !wd.contains(&weekday) {
                    continue;
                }
            }
            for tod in &tods {
                let candidate = day.checked_mul(86_400)?.checked_add(*tod)?;
                if candidate > after_epoch_secs {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

pub fn next_elapse_utc(spec: &str, after_epoch_secs: i64) -> Result<Option<i64>, String> {
    Ok(parse_on_calendar(spec)?.next_elapse_utc(after_epoch_secs))
}

/// Format epoch seconds as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_epoch_utc(secs: i64) -> String {
    // Clamp to 0000-01-01..=9999-12-31 23:59:59 UTC.
    let secs = secs.clamp(-62_167_219_200, 253_402_300_799);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

// ---------- journal tail (plan + parse, never execute) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalTailPlan {
    pub program: &'static str,
    pub args: Vec<String>,
    pub note: String,
}

/// Build (never run) a `journalctl` argv for one unit. The unit id
/// is validated and passed as a single argv element after `--unit=`,
/// so no shell or option injection is possible.
pub fn journal_tail_plan(
    unit: &str,
    scope: UnitScope,
    lines: usize,
    follow: bool,
) -> Result<JournalTailPlan, String> {
    validate_service_id(unit)?;
    let lines = lines.clamp(1, 10_000);
    let mut args: Vec<String> = Vec::new();
    if scope == UnitScope::User {
        args.push("--user".into());
    }
    args.push(format!("--unit={unit}"));
    args.push("--output=json".into());
    args.push("--no-pager".into());
    args.push(format!("--lines={lines}"));
    if follow {
        args.push("--follow".into());
    }
    Ok(JournalTailPlan {
        program: "journalctl",
        args,
        note: "plan only: run through the caller's confirmation/audit path; \
               journal access may need adm/systemd-journal group membership"
            .into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub epoch_us: Option<i64>,
    pub unit: String,
    /// Syslog priority 0 (emerg) .. 7 (debug); 6 when absent.
    pub priority: u8,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JournalValue {
    Str(String),
    Bare(String),
    Nested,
}

/// Top-level members of one journal JSON object. Nested fields are
/// never promoted to top level, and a duplicate top-level key makes
/// the whole line untrustworthy (`None`) instead of first-wins, so a
/// spoofed duplicate MESSAGE/PRIORITY cannot hide the real field.
/// String values are strict JSON strings: invalid escapes, lone
/// surrogates and raw control characters reject the line instead
/// of being silently repaired into a plausible message.
fn journal_top_level(line: &str) -> Option<Vec<(String, JournalValue)>> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    let ws = |pos: &mut usize| {
        while bytes.get(*pos).is_some_and(|b| b.is_ascii_whitespace()) {
            *pos += 1;
        }
    };
    fn parse_string(s: &str, pos: &mut usize) -> Option<String> {
        let rest = s.get(*pos..)?.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut consumed = 1usize;
        while let Some(c) = chars.next() {
            consumed += c.len_utf8();
            match c {
                '"' => {
                    *pos += consumed;
                    return Some(out);
                }
                '\\' => {
                    let e = chars.next()?;
                    consumed += e.len_utf8();
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'u' => {
                            let hex: String = chars.by_ref().take(4).collect();
                            if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return None;
                            }
                            consumed += 4;
                            let v = u32::from_str_radix(&hex, 16).ok()?;
                            if (0xd800..0xdc00).contains(&v) {
                                // High surrogate: only a following
                                // \uDC00-\uDFFF completes it.
                                let rest: String = chars.by_ref().take(6).collect();
                                consumed += rest.len();
                                let low = rest
                                    .strip_prefix("\\u")
                                    .filter(|h| {
                                        h.len() == 4 && h.bytes().all(|b| b.is_ascii_hexdigit())
                                    })
                                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    .filter(|l| (0xdc00..0xe000).contains(l))?;
                                let c = 0x1_0000 + ((v - 0xd800) << 10) + (low - 0xdc00);
                                out.push(char::from_u32(c)?);
                            } else if (0xdc00..0xe000).contains(&v) {
                                return None; // lone low surrogate
                            } else {
                                out.push(char::from_u32(v)?);
                            }
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
            if out.len() > 8192 {
                // Still consume to the closing quote via the caller
                // bound on line length; value is truncated as before.
                // (Journal messages are sanitised/capped downstream.)
            }
        }
        None
    }
    ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut fields: Vec<(String, JournalValue)> = Vec::new();
    loop {
        ws(&mut pos);
        if bytes.get(pos) == Some(&b'}') {
            pos += 1;
            break;
        }
        let key = parse_string(line, &mut pos)?;
        if fields.iter().any(|(k, _)| *k == key) {
            return None; // duplicate top-level key: fail closed
        }
        ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return None;
        }
        pos += 1;
        ws(&mut pos);
        let value = match bytes.get(pos) {
            Some(b'"') => JournalValue::Str(parse_string(line, &mut pos)?),
            Some(b'{') | Some(b'[') => {
                // Skip the nested value, respecting strings.
                let mut depth = 0i32;
                while let Some(&b) = bytes.get(pos) {
                    match b {
                        b'"' => {
                            parse_string(line, &mut pos)?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            pos += 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    pos += 1;
                }
                if depth != 0 {
                    return None;
                }
                JournalValue::Nested
            }
            Some(_) => {
                let start = pos;
                while bytes
                    .get(pos)
                    .is_some_and(|b| !matches!(b, b',' | b'}') && !b.is_ascii_whitespace())
                {
                    pos += 1;
                }
                if start == pos {
                    return None;
                }
                // Bare values must be strict JSON literals/numbers;
                // `tru`/`01`/`+1` makes the whole line malformed
                // evidence, not a field to silently ignore.
                let bare = &line[start..pos];
                let valid = matches!(bare, "true" | "false" | "null") || {
                    let s = bare.strip_prefix('-').unwrap_or(bare);
                    let (int, rest) = match s.find(['.', 'e', 'E']) {
                        Some(i) => (&s[..i], &s[i..]),
                        None => (s, ""),
                    };
                    let int_ok = int == "0"
                        || (!int.is_empty()
                            && !int.starts_with('0')
                            && int.bytes().all(|b| b.is_ascii_digit()));
                    let rest_ok = if let Some(frac) = rest.strip_prefix('.') {
                        let (frac, exp) = match frac.find(['e', 'E']) {
                            Some(i) => (&frac[..i], &frac[i..]),
                            None => (frac, ""),
                        };
                        !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) && exp_ok(exp)
                    } else {
                        exp_ok(rest)
                    };
                    fn exp_ok(exp: &str) -> bool {
                        if exp.is_empty() {
                            return true;
                        }
                        let Some(digits) = exp[1..].strip_prefix(['+', '-']).or(Some(&exp[1..]))
                        else {
                            return false;
                        };
                        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                    }
                    int_ok && rest_ok
                };
                if !valid {
                    return None;
                }
                JournalValue::Bare(bare.to_string())
            }
            None => return None,
        };
        fields.push((key, value));
        if fields.len() > 256 {
            return None;
        }
        ws(&mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return None,
        }
    }
    ws(&mut pos);
    (pos == bytes.len()).then_some(fields)
}

/// Parse `journalctl --output=json` lines for one unit. Messages are
/// sanitised and credential-looking arguments redacted; malformed
/// lines are skipped, never guessed. Bounded to 10,000 entries.
pub fn parse_journal_json(text: &str) -> Vec<JournalEntry> {
    let mut out = Vec::new();
    for line in text.lines().take(20_000) {
        if line.len() > 65_536 {
            continue;
        }
        let Some(fields) = journal_top_level(line) else {
            continue;
        };
        // journalctl emits these fields as JSON strings. A bare or
        // nested value is malformed evidence: MESSAGE/PRIORITY in
        // that shape reject the line (never downgrade an err to
        // info), and a malformed _SYSTEMD_UNIT must not fall back
        // to a spoofed UNIT.
        let field = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
        let Some(JournalValue::Str(message)) = field("MESSAGE") else {
            continue;
        };
        let message = message.clone();
        let epoch_us = match field("__REALTIME_TIMESTAMP") {
            Some(JournalValue::Str(v)) => crate::parse_canonical_u64(v)
                .and_then(|us| i64::try_from(us).ok())
                .filter(|us| *us > 0),
            _ => None,
        };
        let priority = match field("PRIORITY") {
            None => 6,
            Some(JournalValue::Str(v)) => match crate::parse_canonical_u64(v) {
                Some(p) if p <= 7 => p as u8,
                // Out of range is malformed evidence; folding it
                // to info would downgrade a possible error.
                Some(_) => continue,
                None => continue,
            },
            Some(_) => continue,
        };
        let unit = match field("_SYSTEMD_UNIT").or_else(|| field("UNIT")) {
            // A unit identity that is not a valid unit id is
            // dropped, never carried as a free-form spoof string.
            Some(JournalValue::Str(u)) if crate::validate_service_id(u).is_ok() => u.clone(),
            _ => String::new(),
        };
        out.push(JournalEntry {
            epoch_us,
            unit: sanitize_text(&unit, 255),
            priority,
            message: redact_exec(&sanitize_text(&message, 2048)),
        });
        if out.len() >= 10_000 {
            break;
        }
    }
    out
}

impl JournalEntry {
    pub fn priority_label(&self) -> &'static str {
        match self.priority {
            0 => "emerg",
            1 => "alert",
            2 => "crit",
            3 => "err",
            4 => "warning",
            5 => "notice",
            6 => "info",
            _ => "debug",
        }
    }
    pub fn time_utc(&self) -> Option<String> {
        self.epoch_us
            .map(|us| format_epoch_utc(us.div_euclid(1_000_000)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unitfiles::parse_unit_file;

    #[test]
    fn unit_names_kinds_templates_instances() {
        let n = parse_unit_name("sshd.service").unwrap();
        assert_eq!(n.kind, UnitKind::Service);
        assert_eq!(n.template, None);
        let t = parse_unit_name("getty@.service").unwrap();
        assert!(t.is_template);
        assert_eq!(t.template.as_deref(), Some("getty"));
        let i = parse_unit_name("getty@tty1.service").unwrap();
        assert_eq!(i.instance.as_deref(), Some("tty1"));
        assert_eq!(
            parse_unit_name("backup.timer").unwrap().kind,
            UnitKind::Timer
        );
        assert_eq!(parse_unit_name("x.weird").unwrap().kind, UnitKind::Unknown);
        assert!(parse_unit_name("no-suffix").is_err());
        assert!(parse_unit_name("../evil.service").is_err());
        assert!(parse_unit_name("@tty1.service").is_err());
    }

    #[test]
    fn instantiate_expands_and_refuses_hostile() {
        let u = instantiate_template(
            "worker@.service",
            "queue-1",
            "[Service]\nExecStart=/bin/worker --queue %i --name %n --stem %N --tpl %p --pct %% --host %H\n",
        )
        .unwrap();
        assert_eq!(u.id, "worker@queue-1.service");
        assert!(u.text.contains("--queue queue-1"));
        assert!(u.text.contains("--name worker@queue-1.service"));
        assert!(u.text.contains("--pct %"));
        assert_eq!(u.unexpanded, vec!["%H"]);
        assert!(instantiate_template("worker@.service", "../etc", "x").is_err());
        assert!(instantiate_template("worker@.service", "a/b", "x").is_err());
        assert!(instantiate_template("worker@.service", "%i", "x").is_err());
        assert!(instantiate_template("plain.service", "x", "x").is_err());
        assert_eq!(unescape_instance("dev-sda\\x2d1"), "dev-sda-1");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn user_dirs_precedence_and_relative_ignored() {
        let dirs = user_unit_dirs(
            Some("/home/u"),
            Some("/home/u/.config"),
            None,
            Some("/run/user/1000"),
        );
        assert_eq!(dirs[0], PathBuf::from("/home/u/.config/systemd/user"));
        assert_eq!(dirs[1], PathBuf::from("/etc/systemd/user"));
        assert!(dirs.contains(&PathBuf::from("/run/user/1000/systemd/user")));
        assert!(dirs.contains(&PathBuf::from("/home/u/.local/share/systemd/user")));
        let rel = user_unit_dirs(Some("relative"), Some("also/relative"), None, None);
        assert!(rel.iter().all(|p| p.is_absolute()));
        assert_eq!(UnitScope::User.systemctl_args(), &["--user"]);
    }

    #[test]
    fn graph_missing_cycles_conflicts_order() {
        let units = vec![
            parse_unit_file(
                "a.service",
                "/x",
                "[Unit]\nAfter=b.service\nRequires=b.service\nConflicts=c.service\n",
            ),
            parse_unit_file("b.service", "/x", "[Unit]\nAfter=network.target\n"),
            parse_unit_file(
                "c.service",
                "/x",
                "[Unit]\nWants=a.service missing.service\n",
            ),
        ];
        let r = analyse_graph(&units);
        assert!(r
            .missing
            .contains(&("b.service".into(), "network.target".into())));
        assert!(r
            .missing
            .contains(&("c.service".into(), "missing.service".into())));
        assert_eq!(r.conflicts, vec![("a.service".into(), "c.service".into())]);
        assert_eq!(r.wanted_by_units["a.service"], vec!["c.service"]);
        assert!(r.cycles.is_empty());
        assert_eq!(r.start_order.first().map(String::as_str), Some("b.service"));

        let cyclic = vec![
            parse_unit_file("x.service", "/x", "[Unit]\nAfter=y.service\n"),
            parse_unit_file("y.service", "/x", "[Unit]\nAfter=x.service\n"),
        ];
        let r = analyse_graph(&cyclic);
        assert_eq!(r.cycles.len(), 1);
        assert!(r.start_order.is_empty(), "no fake order for a cycle");
    }

    #[test]
    fn timespans() {
        assert_eq!(parse_timespan_us("15s"), Some(15_000_000));
        assert_eq!(parse_timespan_us("2h 30min"), Some(9_000_000_000));
        assert_eq!(parse_timespan_us("1w"), Some(604_800_000_000));
        assert_eq!(parse_timespan_us("250ms"), Some(250_000));
        assert_eq!(parse_timespan_us("42"), Some(42_000_000));
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        assert_eq!(parse_timespan_us("-5s"), None);
        assert_eq!(parse_timespan_us("5fortnights"), None);
        assert_eq!(parse_timespan_us(""), None);
        assert_eq!(format_timespan_us(9_000_000_000), "2h 30min");
        assert_eq!(format_timespan_us(0), "0s");
    }

    #[test]
    fn calendar_next_elapse_utc() {
        // 2026-12-18 11:25:52 UTC (Friday).
        let after = days_from_civil(2026, 12, 18) * 86_400 + 11 * 3600 + 25 * 60 + 52;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("daily", after).unwrap().unwrap()),
            "2026-12-19 00:00:00 UTC"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("Mon..Fri 09:00", after).unwrap().unwrap()),
            "2026-12-21 09:00:00 UTC",
            "Friday 09:00 already passed; next weekday is Monday"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-*-01 04:30:00", after).unwrap().unwrap()),
            "2027-01-01 04:30:00 UTC"
        );
        assert_eq!(
            format_epoch_utc(next_elapse_utc("hourly", after).unwrap().unwrap()),
            "2026-12-18 12:00:00 UTC"
        );
        // Leap day and impossible dates.
        let feb = days_from_civil(2027, 3, 1) * 86_400;
        assert_eq!(
            format_epoch_utc(next_elapse_utc("*-02-29 00:00", feb).unwrap().unwrap()),
            "2028-02-29 00:00:00 UTC"
        );
        assert_eq!(next_elapse_utc("*-02-30 00:00", after).unwrap(), None);
        assert!(parse_on_calendar("daily Europe/Berlin").is_err());
        assert!(parse_on_calendar("*-*-* 25:00").is_err());
        // Strictly after: exact elapse rolls to the next one.
        let exact = days_from_civil(2026, 12, 19) * 86_400;
        assert_eq!(
            next_elapse_utc("daily", exact).unwrap(),
            Some(exact + 86_400)
        );
    }

    #[test]
    fn journal_plan_and_parse() {
        let plan = journal_tail_plan("sshd.service", UnitScope::User, 50, true).unwrap();
        assert_eq!(plan.program, "journalctl");
        assert!(plan.args.contains(&"--user".to_string()));
        assert!(plan.args.contains(&"--unit=sshd.service".to_string()));
        assert!(plan.args.contains(&"--follow".to_string()));
        assert!(journal_tail_plan("--output=cat", UnitScope::System, 5, false).is_err());
        assert!(journal_tail_plan("a.service;rm", UnitScope::System, 5, false).is_err());

        let text = "{\"__REALTIME_TIMESTAMP\":\"1766051152000000\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"sshd.service\",\"MESSAGE\":\"failed password=hunter2 for user\"}\nnot json\n{\"MESSAGE\":\"ok\",\"PRIORITY\":\"99\"}\n";
        let entries = parse_journal_json(text);
        // Out-of-range priority (99) rejects its line (proof64).
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].priority_label(), "err");
        assert!(!entries[0].message.contains("hunter2"));
        assert!(entries[0].time_utc().unwrap().ends_with("UTC"));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    use crate::unitfiles::parse_unit_file;
    #[test]
    fn before_self_conflict_and_duplicate_units_are_not_false_ready() {
        let units = vec![
            parse_unit_file(
                "a.service",
                "/x",
                "[Unit]\nBefore=b.service\nConflicts=a.service\n",
            ),
            parse_unit_file("b.service", "/x", "[Unit]\nBefore=a.service\n"),
            parse_unit_file("a.service", "/y", "[Unit]\nDescription=dupe\n"),
        ];
        let r = analyse_graph(&units);
        assert!(
            !r.cycles.is_empty(),
            "Before cycle/self-conflict missed: {r:?}"
        );
        assert!(r.start_order.is_empty());
        assert!(r
            .conflicts
            .contains(&("a.service".into(), "a.service".into())));
        let self_before = vec![parse_unit_file(
            "s.service",
            "/x",
            "[Unit]\nBefore=s.service\n",
        )];
        assert!(!analyse_graph(&self_before).cycles.is_empty());
    }
    #[test]
    fn deep_graph_and_instantiate_cap() {
        let n = 20_000;
        let units: Vec<UnitFile> = (0..n)
            .map(|i| {
                let mut u = UnitFile {
                    id: format!("s{i}.service"),
                    ..Default::default()
                };
                if i + 1 < n {
                    u.after = vec![format!("s{}.service", i + 1)];
                }
                u
            })
            .collect();
        let r = analyse_graph(&units);
        assert_eq!(r.start_order.len(), n);
        assert!(instantiate_template("w@.service", "x", &"a".repeat(600_000)).is_err());
        assert!(parse_on_calendar("*-*-* 00:00/4294967295").is_ok());
        assert!(parse_journal_json(
            "{\"x\":\"\\\"MESSAGE\\\":\\\"evil\\\"\",\"MESSAGE\":\"real\"}"
        )[0]
        .message
        .contains("real"));
    }
}

#[cfg(test)]
mod chunk3_epoch_tests {
    use super::{
        analyse_graph, format_epoch_utc, instantiate_template, next_elapse_utc, parse_on_calendar,
    };
    use crate::unitfiles::UnitFile;
    #[test]
    fn epoch_clamp_and_next_elapse_overflow() {
        assert!(format_epoch_utc(i64::MAX).starts_with("9999-12-31"));
        assert!(format_epoch_utc(i64::MIN).starts_with("0000-01-01"));
        assert_eq!(next_elapse_utc("daily", i64::MAX).unwrap(), None);
        assert_eq!(next_elapse_utc("daily", i64::MIN).unwrap(), None);
    }

    #[test]
    fn proof5_template_escape_and_calendar_and_conflicts() {
        // \xHH escapes must not smuggle argument injection into %I.
        assert!(instantiate_template(
            "foo@.service",
            r"a\x20--config\x3d\x2fetc\x2fevil",
            "[Service]\nExecStart=/bin/app --name=%I\n"
        )
        .is_err());
        assert!(instantiate_template(
            "foo@.service",
            "tty1",
            "[Service]\nExecStart=/bin/app --name=%I\n"
        )
        .is_ok());
        // Empty calendar spec is not a daily-midnight schedule.
        assert!(parse_on_calendar("").is_err());
        assert!(parse_on_calendar("   ").is_err());
        // Asymmetric Conflicts= is still a conflict pair.
        let a = UnitFile {
            id: "a.service".into(),
            ..Default::default()
        };
        let mut b = UnitFile {
            id: "b.service".into(),
            ..Default::default()
        };
        b.conflicts = vec!["a.service".into()];
        let report = analyse_graph(&[a.clone(), b.clone()]);
        assert_eq!(
            report.conflicts,
            vec![("a.service".to_string(), "b.service".to_string())]
        );
        // Mutual declaration is one pair, not two; a self-conflict
        // is reported as its own (a, a) pair.
        let mut a2 = a;
        a2.conflicts = vec!["b.service".into(), "a.service".into()];
        let report = analyse_graph(&[a2, b]);
        assert_eq!(
            report.conflicts,
            vec![
                ("a.service".to_string(), "a.service".to_string()),
                ("a.service".to_string(), "b.service".to_string())
            ]
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_journal_duplicate_and_nested_fields_do_not_spoof() {
        // Duplicate PRIORITY: first (debug) must not hide the real err.
        let dup = "{\"MESSAGE\":\"boom\",\"PRIORITY\":\"7\",\"PRIORITY\":\"3\"}";
        assert!(
            parse_journal_json(dup).is_empty(),
            "duplicate field line accepted"
        );
        // Nested object fields are not top-level journal fields.
        let nested = "{\"x\":{\"MESSAGE\":\"fake\",\"PRIORITY\":\"7\"},\"MESSAGE\":\"real\",\"PRIORITY\":\"3\"}";
        let e = parse_journal_json(nested);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].message, "real");
        assert_eq!(e[0].priority, 3);
        let only_nested = "{\"x\":{\"MESSAGE\":\"fake\"}}";
        assert!(parse_journal_json(only_nested).is_empty());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_journal_malformed_not_downgraded_or_spoofed() {
        // Invalid JSON escape / raw control in a string: line skipped.
        assert!(parse_journal_json(r#"{"MESSAGE":"bad \x escape"}"#).is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"bad\u{1}ctl\"}").is_empty());
        // Bare (non-string) MESSAGE is not journal evidence.
        assert!(parse_journal_json(r#"{"MESSAGE":123}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":true}"#).is_empty());
        // Malformed priority must not silently become info (6).
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"03"}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":3}"#).is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"+3"}"#).is_empty());
        let ok = parse_journal_json(r#"{"MESSAGE":"x","PRIORITY":"3"}"#);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].priority, 3);
        // Non-canonical / negative timestamps are unknown, not epoch 0.
        for ts in ["+123", "-5", "0123"] {
            let e = parse_journal_json(&format!(
                r#"{{"MESSAGE":"x","__REALTIME_TIMESTAMP":"{ts}"}}"#
            ));
            assert_eq!(e.len(), 1, "{ts}");
            assert_eq!(e[0].epoch_us, None, "{ts}");
        }
        // A nested _SYSTEMD_UNIT must not fall back to a spoofed UNIT.
        let e =
            parse_journal_json(r#"{"MESSAGE":"x","_SYSTEMD_UNIT":{"a":1},"UNIT":"evil.service"}"#);
        assert_eq!(e[0].unit, "");
        // Valid surrogate pair decodes to the real character.
        let e = parse_journal_json(r#"{"MESSAGE":"hi \ud83d\ude00"}"#);
        assert_eq!(e[0].message, "hi \u{1f600}");
        // Lone surrogate is malformed JSON text for our purposes.
        assert!(parse_journal_json(r#"{"MESSAGE":"hi \ud83d x"}"#).is_empty());
    }

    #[test]
    fn proof49_timespan_infinity_sentinel_not_a_finite_value() {
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        assert_eq!(
            parse_timespan_us("340282366920938463463374607431768211455us"),
            None
        );
        assert_eq!(
            parse_timespan_us("340282366920938463463374607431768211454us"),
            Some(u128::MAX - 1)
        );
        assert_eq!(parse_timespan_us("1h 30min"), Some(5_400_000_000));
    }

    #[test]
    fn proof49_validate_instance_edges() {
        for bad in [
            ".",
            "-",
            ":",
            ".hidden",
            "trailing.",
            "a\\x00b",
            "a\\x07b",
            "_",
        ] {
            assert!(validate_instance(bad).is_err(), "{bad:?}");
        }
        for good in ["tty1", "a-b_c:1", "queue1"] {
            assert!(validate_instance(good).is_ok(), "{good:?}");
        }
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_journal_bare_priority_unit_timestamp_strict() {
        // Invalid bare JSON values reject the line; valid bare
        // true/null/number in other fields is fine.
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":tru}").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":01}").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"X\":+1}").is_empty());
        assert_eq!(
            parse_journal_json("{\"MESSAGE\":\"x\",\"X\":true,\"Y\":null,\"Z\":-1.5e3}").len(),
            1
        );
        // Out-of-range priority is malformed evidence, never info.
        assert!(parse_journal_json("{\"MESSAGE\":\"x\",\"PRIORITY\":\"99\"}").is_empty());
        // Unit identity must be a valid unit id or empty, never a
        // free-form spoof string; zero timestamp is unstamped.
        let e = parse_journal_json(
            "{\"MESSAGE\":\"x\",\"_SYSTEMD_UNIT\":\"evil unit\",\"__REALTIME_TIMESTAMP\":\"0\"}",
        );
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].unit, "");
        assert_eq!(e[0].epoch_us, None);
    }
    #[test]
    fn proof64_calendar_plus_and_duplicates_refused() {
        assert!(parse_on_calendar("*-*-* +1:00").is_err());
        assert!(parse_on_calendar("*-*-* 01,01:00").is_err());
        assert!(parse_on_calendar("*-*-* 00..02,01:00").is_err());
        assert!(parse_on_calendar("Mon,Mon *-*-* 00:00").is_err());
        assert!(parse_on_calendar("Mon..Wed,Tue *-*-* 00:00").is_err());
        assert!(parse_on_calendar("*-*-* 00:00/+2").is_err());
        assert!(parse_on_calendar("Mon *-*-* 01,02:00").is_ok());
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_timespan_calendar_ascii_space_only() {
        // systemd spans/calendar specs are ASCII-space separated
        // with exact lowercase infinity; Unicode-whitespace
        // trim/split repaired NBSP-glued spellings systemd
        // refuses, and INFINITY case-folded into the sentinel.
        assert_eq!(parse_timespan_us("1h 30min"), Some(5_400_000_000));
        assert_eq!(parse_timespan_us("infinity"), Some(u128::MAX));
        for bad in [
            "1h\u{a0}30min",
            "\u{a0}1h",
            "1h\u{2028}30min",
            "INFINITY",
            "Infinity",
            " infinity",
            "infinity ",
        ] {
            assert_eq!(parse_timespan_us(bad), None, "{bad:?}");
        }
        assert!(parse_on_calendar("Mon *-*-* 00:00:00").is_ok());
        for bad in [
            "Mon\u{a0}*-*-* 00:00:00",
            " *-*-* 00:00:00",
            "*-*-* 00:00:00 ",
            "*-*-*\t00:00:00",
        ] {
            assert!(parse_on_calendar(bad).is_err(), "{bad:?}");
        }
    }
}
