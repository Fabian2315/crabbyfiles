//! Version ranges and optional/recommended dependencies.
//!
//! The signed manifest relations (`deps`, Leap-8) deliberately
//! stopped at hard dependencies with an optional minimum
//! version: "no optional or recommended dependencies and no
//! version ranges beyond a minimum" (`README.md`). This module
//! is that missing layer, as a pure planner over
//! already-verified facts:
//!
//! * [`VersionRange`] — npm-style ranges over [`Version`]:
//!   comparators (`>=`, `<=`, `>`, `<`, `=`, `!=`), bare exact
//!   and partial/wildcard versions (`1.2`, `1.2.x`, `1.x`,
//!   `*`), caret (`^1.2.3`, with the 0.x rules), tilde
//!   (`~1.2.3`), hyphen ranges (`1.2.3 - 2.3.4`, partial ends
//!   included), and `||` unions. Prerelease versions only match
//!   a comparator set that names a prerelease of the same
//!   `major.minor.patch` (the npm rule), so `>=1.0.0` never
//!   silently selects `2.0.0-beta`.
//! * [`plan_optional`] — given requested apps, declared
//!   relations with a [`RelationKind`], the offered catalog
//!   (app, version, bytes, revoked flag) and what is
//!   installed, decide what else to include:
//!   required relations must resolve inside their range or
//!   block; recommended relations are included when they
//!   resolve cleanly and skipped *with a named reason*
//!   otherwise; optional relations are included only when the
//!   caller opted in per app. A recommended/optional app that
//!   conflicts with a required/installed app is skipped, never
//!   allowed to break the required set. Cycles among included
//!   apps block (required) or skip the closing edge
//!   (recommended/optional). Download bytes are totalled and
//!   checked against an optional budget: over-budget drops
//!   optional first, then recommended, largest first, and
//!   reports every drop; required apps are never dropped to
//!   fit a budget — that is a blocker.
//!
//! Nothing here fetches, downloads or installs; the signed
//! manifest remains the trust root and callers must only feed
//! offers from a signature-verified manifest. Leap-19 adds
//! the signed line kind this planner was missing:
//! `range-depends: <app>|<dependency>|<kind>|<range>` inside
//! the signed canonical bytes (see [`SignedRangeRelation`]
//! and [`VersionRange::signed_text`]), so a publisher-declared
//! required/recommended/optional range is tamper-evident and
//! stripping or weakening it breaks the signature, exactly
//! like the Leap-8 `depends:`/`conflicts:` lines.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{Manifest, ManifestEntry, Version};

/// Longest range text accepted.
pub const MAX_RANGE_TEXT_LEN: usize = 512;
/// Most comparator sets (`||` alternatives) in one range.
pub const MAX_RANGE_ALTERNATIVES: usize = 16;
/// Most comparators in one set.
pub const MAX_RANGE_COMPARATORS: usize = 32;
/// Most relations one optional plan will consider.
pub const MAX_OPTIONAL_RELATIONS: usize = 4_096;
/// Most apps one optional plan will include.
pub const MAX_OPTIONAL_APPS: usize = 1_024;
/// Deepest dependency chain one optional plan will walk
/// (#823). The walk is recursive, so without a depth bound a
/// chain inside the relation/app caps could still exhaust
/// the stack instead of refusing by name; the batch resolver
/// caps chains at 64, this planner at twice that.
pub const MAX_OPTIONAL_DEPTH: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

impl Op {
    fn label(self) -> &'static str {
        match self {
            Op::Eq => "=",
            Op::Ne => "!=",
            Op::Gt => ">",
            Op::Ge => ">=",
            Op::Lt => "<",
            Op::Le => "<=",
        }
    }
    fn test(self, ord: std::cmp::Ordering) -> bool {
        use std::cmp::Ordering::*;
        match self {
            Op::Eq => ord == Equal,
            Op::Ne => ord != Equal,
            Op::Gt => ord == Greater,
            Op::Ge => ord != Less,
            Op::Lt => ord == Less,
            Op::Le => ord != Greater,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Comparator {
    op: Op,
    version: Version,
}

/// One comparator set (AND) of a [`VersionRange`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct RangeSet {
    comparators: Vec<Comparator>,
    /// Explicit prerelease gate: the `major.minor.patch`
    /// triples whose prereleases may match this set. `None`
    /// (every parsed set) derives the gate from the
    /// comparators, the npm rule. `intersect` sets it
    /// explicitly, because the intersection of two gates is
    /// not always the gate of the merged comparators: merging
    /// `>=1.0.0` with `>=2.0.0-beta <2.0.0` must not start
    /// admitting `2.0.0-beta.1`, which the first range's gate
    /// excludes. An empty explicit gate admits no prerelease.
    gate: Option<BTreeSet<[u64; 3]>>,
}

impl RangeSet {
    fn parsed(comparators: Vec<Comparator>) -> Self {
        Self {
            comparators,
            gate: None,
        }
    }
    fn derived_gate(&self) -> BTreeSet<[u64; 3]> {
        self.comparators
            .iter()
            .filter(|c| !c.version.prerelease.is_empty())
            .map(|c| c.version.parts)
            .collect()
    }
    fn effective_gate(&self) -> BTreeSet<[u64; 3]> {
        match &self.gate {
            Some(gate) => gate.clone(),
            None => self.derived_gate(),
        }
    }
    fn matches_version(&self, version: &Version) -> bool {
        self.comparators
            .iter()
            .all(|c| c.op.test(version.cmp(&c.version)))
            && (version.prerelease.is_empty() || self.effective_gate().contains(&version.parts))
    }
    /// Strongest lower bound (`>`/`>=`), if any: the highest
    /// version, `>` winning a tie.
    fn lower_bound(&self) -> Option<&Comparator> {
        self.comparators
            .iter()
            .filter(|c| matches!(c.op, Op::Gt | Op::Ge))
            .max_by(|a, b| {
                a.version
                    .cmp(&b.version)
                    .then((a.op == Op::Gt).cmp(&(b.op == Op::Gt)))
            })
    }
    /// Strongest upper bound (`<`/`<=`), if any.
    fn upper_bound(&self) -> Option<&Comparator> {
        self.comparators
            .iter()
            .filter(|c| matches!(c.op, Op::Lt | Op::Le))
            .min_by(|a, b| {
                a.version
                    .cmp(&b.version)
                    .then((b.op == Op::Lt).cmp(&(a.op == Op::Lt)))
            })
    }
    /// Whether any version at all matches this set. Decided
    /// by candidate construction, not sampling: an `=` pins
    /// the only candidate; otherwise the smallest release at
    /// or above the lower bound (stepping patch-by-patch past
    /// `!=` exclusions) and, per gated triple, the smallest
    /// admitted prerelease at or above the lower bound
    /// (stepping by appending `.0`, the immediate successor,
    /// past exclusions) are the only places a witness can
    /// hide — if none of those bounded candidates matches,
    /// the interval is empty, the upper bound cuts every
    /// candidate off, or the gate admits no prerelease in it.
    fn satisfiable(&self) -> bool {
        if let Some(eq) = self.comparators.iter().find(|c| c.op == Op::Eq) {
            return self.matches_version(&eq.version);
        }
        let exclusions = self.comparators.iter().filter(|c| c.op == Op::Ne).count();
        let lower = self.lower_bound();
        // Release candidates.
        let mut parts = match lower {
            None => Some([0, 0, 0]),
            Some(c) if !c.version.prerelease.is_empty() || c.op == Op::Ge => Some(c.version.parts),
            Some(c) => next_release(c.version.parts),
        };
        for _ in 0..=exclusions {
            let Some(candidate_parts) = parts else { break };
            if self.matches_version(&make_version(candidate_parts, Vec::new())) {
                return true;
            }
            parts = next_release(candidate_parts);
        }
        // Prerelease candidates, one gated triple at a time.
        for triple in self.effective_gate() {
            let mut ids: Vec<String> = match lower {
                Some(c) if c.version.parts > triple => continue,
                Some(c) if c.version.parts == triple && c.version.prerelease.is_empty() => {
                    continue;
                }
                Some(c) if c.version.parts == triple => {
                    let mut ids = c.version.prerelease.clone();
                    if c.op == Op::Gt {
                        ids.push("0".to_string());
                    }
                    ids
                }
                _ => vec!["0".to_string()],
            };
            for _ in 0..=exclusions {
                if self.matches_version(&make_version(triple, ids.clone())) {
                    return true;
                }
                ids.push("0".to_string());
            }
        }
        false
    }
    /// This set with redundant comparators removed, or `None`
    /// when it admits no version. Keeps the strongest lower
    /// and upper bounds and the `!=` exclusions that fall
    /// inside them; an `=` set collapses to the pin. The
    /// prerelease gate is preserved exactly: when dropping a
    /// comparator would lose a gate triple the comparators
    /// used to name, one naming comparator is kept for it
    /// (so a parsed range stays signable), and an explicit
    /// gate from `intersect` is carried over untouched.
    fn simplified(&self) -> Option<Self> {
        if !self.satisfiable() {
            return None;
        }
        if let Some(eq) = self.comparators.iter().find(|c| c.op == Op::Eq) {
            return Some(Self {
                comparators: vec![eq.clone()],
                gate: None,
            });
        }
        let lower = self.lower_bound().cloned();
        let upper = self.upper_bound().cloned();
        let mut keep: BTreeSet<usize> = BTreeSet::new();
        for (index, comparator) in self.comparators.iter().enumerate() {
            let duplicate = self.comparators[..index].contains(comparator);
            if duplicate {
                continue;
            }
            let keep_it = match comparator.op {
                Op::Gt | Op::Ge => Some(comparator) == lower.as_ref(),
                Op::Lt | Op::Le => Some(comparator) == upper.as_ref(),
                Op::Ne => {
                    // An exclusion outside the bounds, or of a
                    // prerelease the gate already excludes,
                    // excludes nothing.
                    [lower.as_ref(), upper.as_ref()]
                        .into_iter()
                        .flatten()
                        .all(|bound| bound.op.test(comparator.version.cmp(&bound.version)))
                        && (comparator.version.prerelease.is_empty()
                            || self.effective_gate().contains(&comparator.version.parts))
                }
                Op::Eq => unreachable!("handled above"),
            };
            if keep_it {
                keep.insert(index);
            }
        }
        let mut comparators: Vec<Comparator> = keep
            .iter()
            .map(|index| self.comparators[*index].clone())
            .collect();
        let gate =
            if self.gate.is_some() {
                self.gate.clone()
            } else {
                // Restore any gate triple the kept comparators no
                // longer name, with one original comparator each.
                let effective = self.effective_gate();
                for triple in &effective {
                    let named = comparators
                        .iter()
                        .any(|c| !c.version.prerelease.is_empty() && c.version.parts == *triple);
                    if !named {
                        if let Some(carrier) = self.comparators.iter().find(|c| {
                            !c.version.prerelease.is_empty() && c.version.parts == *triple
                        }) {
                            comparators.push(carrier.clone());
                        }
                    }
                }
                None
            };
        Some(Self { comparators, gate })
    }
}

/// The next release version after `parts` (patch, then minor,
/// then major on overflow); `None` past the last version.
fn next_release(parts: [u64; 3]) -> Option<[u64; 3]> {
    if let Some(patch) = parts[2].checked_add(1) {
        return Some([parts[0], parts[1], patch]);
    }
    if let Some(minor) = parts[1].checked_add(1) {
        return Some([parts[0], minor, 0]);
    }
    parts[0].checked_add(1).map(|major| [major, 0, 0])
}

/// A parsed version range: a union (`||`) of comparator sets
/// (AND). An empty set matches any non-prerelease version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRange {
    alternatives: Vec<RangeSet>,
    raw: String,
}

/// Most alternatives an [`VersionRange::intersect`] result may
/// carry; beyond it the intersection is refused (`None`)
/// rather than materialising an unbounded cross product.
pub const MAX_INTERSECT_ALTERNATIVES: usize = 64;
/// Most comparators one intersected set may carry.
pub const MAX_INTERSECT_COMPARATORS: usize = 64;
/// Most alternatives a [`VersionRange::union`] result may
/// carry; beyond it the union is refused (`None`).
pub const MAX_UNION_ALTERNATIVES: usize = 64;

fn make_version(parts: [u64; 3], prerelease: Vec<String>) -> Version {
    let mut raw = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
    if !prerelease.is_empty() {
        raw.push('-');
        raw.push_str(&prerelease.join("."));
    }
    Version {
        parts,
        prerelease,
        raw,
    }
}

/// Parse a partial version: `1`, `1.2`, `1.2.3`, `1.2.x`,
/// `1.2.3-beta.1`. Returns (parts, specified count, prerelease);
/// unspecified/wildcard parts are 0.
fn parse_partial(text: &str) -> Option<([u64; 3], usize, Vec<String>)> {
    let text = text.trim();
    // One optional leading v, never a run of them.
    let text = text.strip_prefix('v').unwrap_or(text);
    if text.starts_with('v') {
        return None;
    }
    if text.is_empty() || text.len() > 64 {
        return None;
    }
    let (core, pre) = match text.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (text, None),
    };
    let mut parts = [0u64; 3];
    let mut specified = 0usize;
    let mut wildcard = false;
    for (i, piece) in core.split('.').enumerate() {
        if i >= 3 {
            return None;
        }
        if matches!(piece, "x" | "X" | "*") {
            wildcard = true;
            continue;
        }
        if wildcard {
            // "1.x.999": a numeric part after a wildcard is
            // not silently truncated away.
            return None;
        }
        if piece.is_empty()
            || !piece.bytes().all(|b| b.is_ascii_digit())
            || (piece.len() > 1 && piece.starts_with('0'))
        {
            return None;
        }
        parts[i] = piece.parse().ok()?;
        specified = i + 1;
    }
    if specified == 0 {
        // Bare wildcard: "*" / "x".
        if matches!(core, "*" | "x" | "X") && pre.is_none() {
            return Some((parts, 0, Vec::new()));
        }
        return None;
    }
    let prerelease = match pre {
        None => Vec::new(),
        Some(p) => {
            if specified != 3 || p.is_empty() {
                return None;
            }
            let ids: Vec<String> = p.split('.').map(|s| s.to_string()).collect();
            if ids.iter().any(|id| {
                id.is_empty()
                    || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || (id.len() > 1
                        && id.starts_with('0')
                        && id.bytes().all(|b| b.is_ascii_digit()))
            }) {
                return None;
            }
            ids
        }
    };
    Some((parts, specified, prerelease))
}

fn bump(parts: [u64; 3], index: usize) -> Option<[u64; 3]> {
    let mut out = parts;
    out[index] = out[index].checked_add(1)?;
    for slot in out.iter_mut().skip(index + 1) {
        *slot = 0;
    }
    Some(out)
}

fn parse_comparator(token: &str) -> Option<Vec<Comparator>> {
    let token = token.trim();
    if token.is_empty() {
        return Some(Vec::new());
    }
    if let Some(rest) = token.strip_prefix('^') {
        let (parts, specified, pre) = parse_partial(rest)?;
        if specified == 0 {
            return Some(Vec::new());
        }
        // Caret: compatible with the left-most non-zero part;
        // partial forms widen (npm rules).
        let upper_index = if parts[0] > 0 || specified == 1 {
            0
        } else if parts[1] > 0 || specified == 2 {
            1
        } else {
            2
        };
        return Some(vec![
            Comparator {
                op: Op::Ge,
                version: make_version(parts, pre),
            },
            Comparator {
                op: Op::Lt,
                version: make_version(bump(parts, upper_index)?, Vec::new()),
            },
        ]);
    }
    if let Some(rest) = token.strip_prefix('~') {
        let (parts, specified, pre) = parse_partial(rest)?;
        if specified == 0 {
            return Some(Vec::new());
        }
        let upper_index = if specified == 1 { 0 } else { 1 };
        return Some(vec![
            Comparator {
                op: Op::Ge,
                version: make_version(parts, pre),
            },
            Comparator {
                op: Op::Lt,
                version: make_version(bump(parts, upper_index)?, Vec::new()),
            },
        ]);
    }
    for (prefix, op) in [
        (">=", Op::Ge),
        ("<=", Op::Le),
        ("!=", Op::Ne),
        (">", Op::Gt),
        ("<", Op::Lt),
        ("=", Op::Eq),
    ] {
        if let Some(rest) = token.strip_prefix(prefix) {
            let (parts, specified, pre) = parse_partial(rest)?;
            if specified == 0 {
                return None; // ">=*" is nonsense, refuse
            }
            if specified == 3 {
                return Some(vec![Comparator {
                    op,
                    version: make_version(parts, pre),
                }]);
            }
            // Partial with an operator (npm): >=1.2 := >=1.2.0,
            // >1.2 := >=1.3.0, <1.2 := <1.2.0, <=1.2 := <1.3.0,
            // =1.2 := >=1.2.0 <1.3.0, !=1.2 is refused (no
            // honest single-set form).
            let low = make_version(parts, Vec::new());
            let high = make_version(bump(parts, specified - 1)?, Vec::new());
            return Some(match op {
                Op::Ge => vec![Comparator {
                    op: Op::Ge,
                    version: low,
                }],
                Op::Gt => vec![Comparator {
                    op: Op::Ge,
                    version: high,
                }],
                Op::Lt => vec![Comparator {
                    op: Op::Lt,
                    version: low,
                }],
                Op::Le => vec![Comparator {
                    op: Op::Lt,
                    version: high,
                }],
                Op::Eq => vec![
                    Comparator {
                        op: Op::Ge,
                        version: low,
                    },
                    Comparator {
                        op: Op::Lt,
                        version: high,
                    },
                ],
                Op::Ne => return None,
            });
        }
    }
    // Bare partial / wildcard / exact.
    let (parts, specified, pre) = parse_partial(token)?;
    if specified == 0 {
        return Some(Vec::new());
    }
    if specified == 3 {
        return Some(vec![Comparator {
            op: Op::Eq,
            version: make_version(parts, pre),
        }]);
    }
    Some(vec![
        Comparator {
            op: Op::Ge,
            version: make_version(parts, Vec::new()),
        },
        Comparator {
            op: Op::Lt,
            version: make_version(bump(parts, specified - 1)?, Vec::new()),
        },
    ])
}

impl VersionRange {
    pub fn parse(text: &str) -> Option<Self> {
        // Range syntax is ASCII. Refuse anything else up front:
        // `trim`/`split_whitespace` honour Unicode whitespace, so
        // "\u{3000}*" would otherwise silently become `*`.
        if !text.is_ascii() {
            return None;
        }
        let raw = text.trim().to_string();
        // Space/tab are the only separators inside the range:
        // control characters (CR/LF/VT/FF/NUL/DEL) must not
        // act as comparator whitespace or ride along in
        // `raw`. Outer padding is trimmed above (corpus pin).
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            return None;
        }
        if raw.is_empty() || raw.len() > MAX_RANGE_TEXT_LEN {
            return None;
        }
        let mut alternatives: Vec<RangeSet> = Vec::new();
        for alt in raw.split("||") {
            if alternatives.len() >= MAX_RANGE_ALTERNATIVES {
                return None;
            }
            let alt = alt.trim();
            if alt.is_empty() {
                return None;
            }
            let mut comparators: Vec<Comparator> = Vec::new();
            // Hyphen range: "1.2.3 - 2.3" (spaces required, so
            // prerelease hyphens are never mistaken for it).
            if let Some((lo, hi)) = alt.split_once(" - ") {
                let (lo_parts, lo_spec, lo_pre) = parse_partial(lo.trim())?;
                let (hi_parts, hi_spec, hi_pre) = parse_partial(hi.trim())?;
                if lo_spec == 0 || hi_spec == 0 {
                    return None;
                }
                comparators.push(Comparator {
                    op: Op::Ge,
                    version: make_version(lo_parts, lo_pre),
                });
                if hi_spec == 3 {
                    comparators.push(Comparator {
                        op: Op::Le,
                        version: make_version(hi_parts, hi_pre),
                    });
                } else {
                    comparators.push(Comparator {
                        op: Op::Lt,
                        version: make_version(bump(hi_parts, hi_spec - 1)?, Vec::new()),
                    });
                }
            } else {
                // Commas separate comparators; an empty segment
                // ("," / ",," / trailing comma) is malformed,
                // not the any-range.
                for segment in alt.split(',') {
                    if segment.trim().is_empty() {
                        return None;
                    }
                    for token in segment.split_whitespace() {
                        comparators.extend(parse_comparator(token)?);
                        if comparators.len() > MAX_RANGE_COMPARATORS {
                            return None;
                        }
                    }
                }
                if comparators.is_empty()
                    && !matches!(alt, "*" | "x" | "X" | "^*" | "~*" | "^x" | "~x")
                {
                    return None;
                }
            }
            alternatives.push(RangeSet::parsed(comparators));
        }
        if alternatives.is_empty() {
            return None;
        }
        Some(Self { alternatives, raw })
    }

    /// The `*` range (any release version).
    pub fn any() -> Self {
        Self {
            alternatives: vec![RangeSet::parsed(Vec::new())],
            raw: "*".into(),
        }
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn is_any(&self) -> bool {
        self.alternatives.iter().all(|a| a.comparators.is_empty())
    }

    pub fn matches(&self, version: &Version) -> bool {
        // Prerelease gate (npm) lives in `matches_version`: a
        // prerelease only matches a set naming a prerelease
        // of the same major.minor.patch (or, after
        // `intersect`, a set whose explicit gate kept it).
        self.alternatives
            .iter()
            .any(|set| set.matches_version(version))
    }

    /// Whether this range admits no version at all
    /// (`>=2.0.0 <1.0.0`, `=1.0.0 !=1.0.0`, an interval
    /// between a prerelease and its immediate successor, a
    /// prerelease-only interval whose gate admits none of
    /// it). Exact, by candidate construction per alternative
    /// (see `RangeSet::satisfiable`), so a resolver can name
    /// an impossible range instead of blaming whichever
    /// version happens to be offered.
    pub fn is_empty(&self) -> bool {
        self.alternatives.iter().all(|set| !set.satisfiable())
    }

    /// The same range with empty alternatives dropped,
    /// redundant comparators removed (strongest bounds and
    /// in-interval `!=` exclusions kept), and duplicate
    /// alternatives collapsed. Matching behaviour — prerelease
    /// gate included — is unchanged, and a parsed range stays
    /// signable. An empty range simplifies to the explicit
    /// `>=0.0.0 <0.0.0`, never to `*`.
    pub fn simplify(&self) -> Self {
        let mut alternatives: Vec<RangeSet> = Vec::new();
        for set in &self.alternatives {
            if let Some(simplified) = set.simplified() {
                let duplicate = alternatives.iter().any(|existing: &RangeSet| {
                    existing.comparators == simplified.comparators
                        && existing.effective_gate() == simplified.effective_gate()
                });
                if !duplicate {
                    alternatives.push(simplified);
                }
            }
        }
        if alternatives.is_empty() {
            alternatives.push(RangeSet::parsed(vec![
                Comparator {
                    op: Op::Ge,
                    version: make_version([0, 0, 0], Vec::new()),
                },
                Comparator {
                    op: Op::Lt,
                    version: make_version([0, 0, 0], Vec::new()),
                },
            ]));
        }
        let mut out = Self {
            alternatives,
            raw: String::new(),
        };
        out.raw = out.canonical();
        out
    }

    /// Union of two ranges: a version matches the result
    /// exactly when it matches either input. Alternatives
    /// are concatenated, deduplicated and simplified (empty
    /// ones dropped). Returns `None` when the result would
    /// carry more than [`MAX_UNION_ALTERNATIVES`] alternatives
    /// — refused, never silently truncated.
    pub fn union(&self, other: &Self) -> Option<Self> {
        let mut alternatives: Vec<RangeSet> = Vec::new();
        for set in self.alternatives.iter().chain(&other.alternatives) {
            let duplicate = alternatives.iter().any(|existing: &RangeSet| {
                existing.comparators == set.comparators
                    && existing.effective_gate() == set.effective_gate()
            });
            if !duplicate {
                alternatives.push(set.clone());
            }
        }
        if alternatives.len() > MAX_UNION_ALTERNATIVES {
            return None;
        }
        let joined = Self {
            alternatives,
            raw: String::new(),
        };
        Some(joined.simplify())
    }

    /// Intersection of two ranges: a version matches the
    /// result exactly when it matches both inputs, prerelease
    /// gates included (see `RangeSet::gate`). This is the
    /// operation dependency resolution needs when two apps
    /// constrain the same dependency: intersect their ranges,
    /// then ask [`Self::max_satisfying`] over the offered
    /// catalog. Returns `None` when the cross product would
    /// exceed [`MAX_INTERSECT_ALTERNATIVES`] sets or
    /// [`MAX_INTERSECT_COMPARATORS`] comparators in one set —
    /// refused, never silently truncated. The result is an
    /// in-memory planner range: its `raw` is the canonical
    /// text, and it is signable only when
    /// [`Self::is_signable`] holds.
    pub fn intersect(&self, other: &Self) -> Option<Self> {
        let count = self
            .alternatives
            .len()
            .checked_mul(other.alternatives.len())?;
        if count > MAX_INTERSECT_ALTERNATIVES {
            return None;
        }
        let mut alternatives = Vec::with_capacity(count);
        for a in &self.alternatives {
            for b in &other.alternatives {
                let mut comparators: Vec<Comparator> = Vec::new();
                for c in a.comparators.iter().chain(&b.comparators) {
                    if !comparators.contains(c) {
                        comparators.push(c.clone());
                    }
                }
                if comparators.len() > MAX_INTERSECT_COMPARATORS {
                    return None;
                }
                let gate: BTreeSet<[u64; 3]> = a
                    .effective_gate()
                    .intersection(&b.effective_gate())
                    .copied()
                    .collect();
                let mut set = RangeSet {
                    comparators,
                    gate: Some(gate),
                };
                // Keep the explicit gate only when it actually
                // restricts beyond the merged comparators, so
                // ordinary intersections stay signable.
                if set.gate.as_ref() == Some(&set.derived_gate()) {
                    set.gate = None;
                }
                alternatives.push(set);
            }
        }
        let mut out = Self {
            alternatives,
            raw: String::new(),
        };
        out.raw = out.canonical();
        Some(out)
    }

    /// Whether this range can be written into a signed
    /// manifest line and parsed back with identical meaning:
    /// no explicit prerelease gate that the comparator text
    /// would lose, and the signed text fits the length cap.
    /// Every parsed range is signable; an `intersect` result
    /// may not be.
    pub fn is_signable(&self) -> bool {
        self.alternatives.iter().all(|set| set.gate.is_none())
            && self.signed_text().len() <= MAX_RANGE_TEXT_LEN
    }

    /// Highest version in `versions` matching this range, or
    /// `None` when none does. Linear, no allocation; the
    /// caller owns bounding the candidate list (the offered
    /// catalog). Ties (equal versions, different spellings)
    /// keep the first.
    pub fn max_satisfying<'a>(&self, versions: &'a [Version]) -> Option<&'a Version> {
        versions
            .iter()
            .filter(|v| self.matches(v))
            .reduce(|best, v| if v > best { v } else { best })
    }

    /// Lowest version in `versions` matching this range.
    pub fn min_satisfying<'a>(&self, versions: &'a [Version]) -> Option<&'a Version> {
        versions
            .iter()
            .filter(|v| self.matches(v))
            .reduce(|best, v| if v < best { v } else { best })
    }

    /// Why `version` does not match, or `None` when it does.
    /// Names the failing comparators of the closest
    /// alternative (fewest failures, first on a tie) and the
    /// prerelease gate when that is what excludes it, so a
    /// blocked dependency can say more than "out of range".
    pub fn explain_mismatch(&self, version: &Version) -> Option<String> {
        if self.matches(version) {
            return None;
        }
        let mut best: Option<Vec<String>> = None;
        for set in &self.alternatives {
            let mut failures: Vec<String> = set
                .comparators
                .iter()
                .filter(|c| !c.op.test(version.cmp(&c.version)))
                .map(|c| format!("{}{}", c.op.label(), c.version.raw))
                .collect();
            if !version.prerelease.is_empty() && !set.effective_gate().contains(&version.parts) {
                failures.push(format!(
                    "prerelease of {}.{}.{} not admitted by this range",
                    version.parts[0], version.parts[1], version.parts[2]
                ));
            }
            if best.as_ref().is_none_or(|b| failures.len() < b.len()) {
                best = Some(failures);
            }
        }
        let failures = best.unwrap_or_default();
        Some(format!(
            "{} does not satisfy {}: fails {}",
            version.raw,
            self.canonical(),
            failures.join(", ")
        ))
    }

    /// Signed-manifest encoding (Leap-19): comparators joined
    /// by `,`, alternatives by `;`, `*` for any — no `|`, no
    /// spaces, so it fits one `range-depends:` field and the
    /// bytes a human audits are the bytes the signature
    /// covers. E.g. `>=1.2.0,<2.0.0;=3.0.0`.
    pub fn signed_text(&self) -> String {
        self.alternatives
            .iter()
            .map(|set| {
                if set.comparators.is_empty() {
                    "*".to_string()
                } else {
                    set.comparators
                        .iter()
                        .map(|c| format!("{}{}", c.op.label(), c.version.raw))
                        .collect::<Vec<_>>()
                        .join(",")
                }
            })
            .collect::<Vec<_>>()
            .join(";")
    }
    /// Parse the signed encoding strictly: the text must
    /// already be canonical (`signed_text()` of the parsed
    /// range equals the input), so `^1.2.3`, `>= 1.2`, or
    /// reordered-but-equivalent spellings in a signed line
    /// are refused instead of silently re-canonicalised.
    pub fn parse_signed_text(text: &str) -> Option<Self> {
        if text.is_empty()
            || text.len() > MAX_RANGE_TEXT_LEN
            || text.chars().any(|c| c.is_whitespace() || c == '|')
        {
            return None;
        }
        let display = text.replace(';', " || ").replace(',', " ");
        let range = Self::parse(&display)?;
        (range.signed_text() == text).then_some(range)
    }
    /// Canonical comparator text, e.g. `>=1.2.0 <2.0.0 || =3.0.0`.
    pub fn canonical(&self) -> String {
        self.alternatives
            .iter()
            .map(|set| {
                if set.comparators.is_empty() {
                    "*".to_string()
                } else {
                    set.comparators
                        .iter()
                        .map(|c| format!("{}{}", c.op.label(), c.version.raw))
                        .collect::<Vec<_>>()
                        .join(" ")
                }
            })
            .collect::<Vec<_>>()
            .join(" || ")
    }
}

/// How strongly an app wants another app present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelationKind {
    /// Must resolve in range or the plan blocks.
    Required,
    /// Included when it resolves cleanly; skipped with a
    /// named reason otherwise.
    Recommended,
    /// Included only when the caller opted in for that app.
    Optional,
}

impl RelationKind {
    /// Signed-line token (same spelling as the label).
    pub fn token(self) -> &'static str {
        self.label()
    }
    pub fn from_token(text: &str) -> Option<Self> {
        match text {
            "required" => Some(Self::Required),
            "recommended" => Some(Self::Recommended),
            "optional" => Some(Self::Optional),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RelationKind::Required => "required",
            RelationKind::Recommended => "recommended",
            RelationKind::Optional => "optional",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangedRelation {
    pub app_id: String,
    pub dependency: String,
    pub kind: RelationKind,
    /// Range text as declared; parsed by the planner so a
    /// malformed range is a named blocker/skip, not a panic.
    pub range: String,
}

/// One publisher-signed ranged relation (Leap-19), as
/// carried on a manifest entry: `range` is the canonical
/// signed encoding ([`VersionRange::signed_text`]), validated
/// at manifest parse/sign time. The owning app is the entry
/// it sits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRangeRelation {
    pub dependency: String,
    pub kind: RelationKind,
    pub range: String,
}

impl SignedRangeRelation {
    /// Build from a human range (`^1.2.3`), storing the
    /// canonical signed encoding. `None` for a bad range.
    pub fn new(dependency: impl Into<String>, kind: RelationKind, range: &str) -> Option<Self> {
        let parsed = VersionRange::parse(range)?;
        Some(Self {
            dependency: dependency.into(),
            kind,
            range: parsed.signed_text(),
        })
    }
    pub fn parsed_range(&self) -> Option<VersionRange> {
        VersionRange::parse_signed_text(&self.range)
    }
    /// Display form, e.g. `required com.example.runtime >=1.2.0 <2.0.0`.
    pub fn label(&self) -> String {
        let range = self
            .parsed_range()
            .map(|r| r.canonical())
            .unwrap_or_else(|| self.range.clone());
        format!("{} {} {}", self.kind.label(), self.dependency, range)
    }
}

/// Every ranged relation a signature-verified manifest
/// declares (Leap-19): Leap-8 `depends:` minimums become
/// required `>=min` (or `*`) relations and signed
/// `range-depends:` lines keep their kind, ready for
/// [`plan_optional`]. Conflicts are not ranged relations and
/// stay with the deps planner / offer rows. The caller must
/// have verified the signature first.
pub fn ranged_relations_from_manifest(manifest: &Manifest) -> Vec<RangedRelation> {
    let mut out = Vec::new();
    for entry in &manifest.entries {
        for dep in &entry.depends_on {
            out.push(RangedRelation {
                app_id: entry.app_id.clone(),
                dependency: dep.app_id.clone(),
                kind: RelationKind::Required,
                range: match &dep.min_version {
                    Some(min) => format!(">={}", min.raw),
                    None => "*".into(),
                },
            });
        }
        for rel in &entry.range_relations {
            out.push(RangedRelation {
                app_id: entry.app_id.clone(),
                dependency: rel.dependency.clone(),
                kind: rel.kind,
                range: rel
                    .parsed_range()
                    .map(|r| r.canonical())
                    .unwrap_or_else(|| rel.range.clone()),
            });
        }
    }
    out
}

/// Why installing `entry` alone would violate its signed
/// *required* ranged relations against the installed set
/// (Leap-19 single-app gate, companion to
/// `deps::signed_install_blockers`). Recommended/optional
/// relations never block a single install; they are planner
/// inclusions. Empty = clear.
pub fn signed_range_blockers(
    entry: &ManifestEntry,
    installed: &[(String, Version)],
) -> Vec<String> {
    let mut blockers = Vec::new();
    for rel in &entry.range_relations {
        if rel.kind != RelationKind::Required {
            continue;
        }
        let Some(range) = rel.parsed_range() else {
            blockers.push(format!(
                "{} declares an unreadable signed range for {}; refusing",
                entry.app_id, rel.dependency
            ));
            continue;
        };
        if range.is_empty() {
            blockers.push(format!(
                "{} declares a signed range for {} ({}) that admits no version at all; refusing",
                entry.app_id,
                rel.dependency,
                range.canonical()
            ));
            continue;
        }
        match installed.iter().find(|(id, _)| id == &rel.dependency) {
            None => blockers.push(format!(
                "{} requires {} {}, which is not installed; install it first (or resolve the set together)",
                entry.app_id,
                rel.dependency,
                range.canonical()
            )),
            Some((_, have)) if !range.matches(have) => blockers.push(format!(
                "{} requires {} {}, but v{have} is installed; update it first",
                entry.app_id,
                rel.dependency,
                range.canonical()
            )),
            _ => {}
        }
    }
    blockers
}

/// One offered build from a verified manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedApp {
    pub app_id: String,
    pub version: Version,
    pub size_bytes: u64,
    pub revoked: bool,
    pub conflicts_with: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptionalPolicy {
    /// Apps the caller opted into for optional relations.
    pub opt_in: BTreeSet<String>,
    /// Download budget; `None` = unbounded.
    pub max_download_bytes: Option<u64>,
    /// Include recommended relations (default true via
    /// [`OptionalPolicy::new`]; a derived `Default` has this
    /// false, which reads as "required + opted-in only").
    pub include_recommended: bool,
}

impl OptionalPolicy {
    pub fn new() -> Self {
        Self {
            opt_in: BTreeSet::new(),
            max_download_bytes: None,
            include_recommended: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InclusionAction {
    Install,
    Update,
    AlreadySatisfied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludedApp {
    pub app_id: String,
    pub version: Version,
    pub action: InclusionAction,
    pub download_bytes: u64,
    /// Strongest relation kind that pulled this app in
    /// (`Required` for directly requested apps).
    pub kind: RelationKind,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedApp {
    pub app_id: String,
    pub kind: RelationKind,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptionalPlan {
    /// Dependencies before dependents.
    pub included: Vec<IncludedApp>,
    pub skipped: Vec<SkippedApp>,
    pub blockers: Vec<String>,
    pub total_download_bytes: u64,
}

impl OptionalPlan {
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty() && !self.included.is_empty()
    }
    pub fn summary(&self) -> String {
        if !self.blockers.is_empty() {
            return format!(
                "cannot resolve: {} blocker(s); first: {}",
                self.blockers.len(),
                self.blockers[0]
            );
        }
        format!(
            "{} app(s) included ({} download bytes), {} skipped",
            self.included.len(),
            self.total_download_bytes,
            self.skipped.len()
        )
    }
}

/// Plan requested apps plus their ranged relations. See the
/// module docs for the inclusion discipline.
pub fn plan_optional(
    requested: &[String],
    relations: &[RangedRelation],
    offered: &[OfferedApp],
    installed: &[(String, Version)],
    policy: &OptionalPolicy,
) -> OptionalPlan {
    let mut plan = OptionalPlan::default();
    if relations.len() > MAX_OPTIONAL_RELATIONS {
        plan.blockers.push(format!(
            "{} relations exceeds the {MAX_OPTIONAL_RELATIONS} cap",
            relations.len()
        ));
        return plan;
    }
    // Duplicate offered/installed records (case-insensitively)
    // are inconsistent facts, not last-wins: a revoked offer
    // followed by a clean duplicate must not resolve clean.
    for (label, ids) in [
        (
            "offered",
            offered
                .iter()
                .map(|o| o.app_id.to_ascii_lowercase())
                .collect::<Vec<_>>(),
        ),
        (
            "installed",
            installed
                .iter()
                .map(|(id, _)| id.to_ascii_lowercase())
                .collect::<Vec<_>>(),
        ),
    ] {
        let mut seen: Vec<&String> = Vec::new();
        for id in &ids {
            if seen.contains(&id) {
                plan.blockers.push(format!(
                    "duplicate {label} record for {id}; refusing to guess"
                ));
            } else {
                seen.push(id);
            }
        }
    }
    if !plan.blockers.is_empty() {
        return plan;
    }
    let offered_map: HashMap<&str, &OfferedApp> =
        offered.iter().map(|o| (o.app_id.as_str(), o)).collect();
    let installed_map: HashMap<&str, &Version> =
        installed.iter().map(|(id, v)| (id.as_str(), v)).collect();
    let mut relations_by_app: BTreeMap<&str, Vec<&RangedRelation>> = BTreeMap::new();
    for relation in relations {
        relations_by_app
            .entry(relation.app_id.as_str())
            .or_default()
            .push(relation);
    }

    // Resolve one app against a range: Ok((version, action,
    // bytes)) or Err(reason). Installed-in-range wins over a
    // download; an offered build must be in range, unrevoked,
    // and not a downgrade of an installed build.
    let resolve = |app: &str,
                   range: &VersionRange,
                   explicit: bool|
     -> Result<(Version, InclusionAction, u64), String> {
        // An explicitly requested app is wanted as offered
        // (#823): the synthetic any-range must not apply
        // the prerelease gate, or a prerelease-only app
        // could never be requested even though the plain
        // resolver installs it. Declared ranges keep their
        // exact semantics, `*` prerelease gate included.
        if !explicit && range.is_empty() {
            return Err(format!(
                "{app} range {} admits no version at all",
                range.canonical()
            ));
        }
        if let Some(version) = installed_map.get(app) {
            if explicit || range.matches(version) {
                return Ok(((*version).clone(), InclusionAction::AlreadySatisfied, 0));
            }
        }
        let Some(offer) = offered_map.get(app) else {
            return Err(format!("{app} is not offered and not installed in range"));
        };
        if offer.revoked {
            return Err(format!("{app} {} is revoked", offer.version.raw));
        }
        if !explicit && !range.matches(&offer.version) {
            return Err(format!(
                "{app} {} is outside range {}",
                offer.version.raw,
                range.raw()
            ));
        }
        if let Some(version) = installed_map.get(app) {
            if offer.version < **version {
                return Err(format!(
                    "{app} offered {} would downgrade installed {}",
                    offer.version.raw, version.raw
                ));
            }
            return Ok((
                offer.version.clone(),
                InclusionAction::Update,
                offer.size_bytes,
            ));
        }
        Ok((
            offer.version.clone(),
            InclusionAction::Install,
            offer.size_bytes,
        ))
    };

    // Worklist of (app, kind, reason, range). Required edges
    // are processed first by sorting each expansion round.
    #[derive(Clone)]
    struct Want {
        app: String,
        kind: RelationKind,
        reason: String,
        range: VersionRange,
        /// Directly requested by the caller: no range gate.
        explicit: bool,
    }
    let mut included: BTreeMap<String, IncludedApp> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut visiting: Vec<String> = Vec::new();
    // Every range an included app was wanted under, so a later
    // required range can re-resolve against all of them (#823)
    // instead of only the range that happened to pin it first.
    let mut wanted_ranges: BTreeMap<String, Vec<(RelationKind, VersionRange, String)>> =
        BTreeMap::new();

    fn visit(
        want: Want,
        relations_by_app: &BTreeMap<&str, Vec<&RangedRelation>>,
        offered_map: &HashMap<&str, &OfferedApp>,
        installed_map: &HashMap<&str, &Version>,
        policy: &OptionalPolicy,
        resolve: &dyn Fn(
            &str,
            &VersionRange,
            bool,
        ) -> Result<(Version, InclusionAction, u64), String>,
        included: &mut BTreeMap<String, IncludedApp>,
        order: &mut Vec<String>,
        visiting: &mut Vec<String>,
        wanted_ranges: &mut BTreeMap<String, Vec<(RelationKind, VersionRange, String)>>,
        plan: &mut OptionalPlan,
    ) {
        if included.contains_key(&want.app) {
            if want.explicit {
                // Already in for a relation; the explicit
                // request adds no range constraint of its own.
                let existing = included.get_mut(&want.app).expect("checked above");
                if want.kind < existing.kind {
                    existing.kind = want.kind;
                }
                return;
            }
            let ranges = wanted_ranges.entry(want.app.clone()).or_default();
            if !ranges
                .iter()
                .any(|(kind, range, _)| *kind == want.kind && range.raw() == want.range.raw())
            {
                ranges.push((want.kind, want.range.clone(), want.reason.clone()));
            }
            let existing = included.get_mut(&want.app).expect("checked above");
            // Already in: strengthen the recorded kind. A
            // required range the included version violates is
            // not automatically a blocker (#823): the first
            // requirer may have pinned the installed build
            // while the offered build satisfies every required
            // range, in which case the plan updates to it.
            // Only when no candidate satisfies all required
            // ranges do the requirers truly disagree.
            if want.kind < existing.kind {
                existing.kind = want.kind;
            }
            if want.kind == RelationKind::Required && !want.range.matches(&existing.version) {
                let required: Vec<&VersionRange> = wanted_ranges[&want.app]
                    .iter()
                    .filter(|(kind, _, _)| *kind == RelationKind::Required)
                    .map(|(_, range, _)| range)
                    .collect();
                let upgrade = offered_map.get(want.app.as_str()).filter(|offer| {
                    !offer.revoked
                        && required.iter().all(|range| range.matches(&offer.version))
                        && installed_map
                            .get(want.app.as_str())
                            .is_none_or(|have| offer.version > **have)
                });
                match upgrade {
                    Some(offer) => {
                        let soft_missed: Vec<(RelationKind, String)> = wanted_ranges[&want.app]
                            .iter()
                            .filter(|(kind, range, _)| {
                                *kind != RelationKind::Required
                                    && !range.matches(&offer.version)
                            })
                            .map(|(kind, _, reason)| (*kind, reason.clone()))
                            .collect();
                        existing.version = offer.version.clone();
                        existing.action = if installed_map.contains_key(want.app.as_str()) {
                            InclusionAction::Update
                        } else {
                            InclusionAction::Install
                        };
                        existing.download_bytes = offer.size_bytes;
                        existing.reason = format!(
                            "{}; moved to {} to satisfy every required range",
                            existing.reason, offer.version.raw
                        );
                        for (kind, reason) in soft_missed {
                            plan.skipped.push(SkippedApp {
                                app_id: want.app.clone(),
                                kind,
                                reason: format!(
                                    "present at {} for a required relation; {} not met",
                                    offer.version.raw, reason
                                ),
                            });
                        }
                    }
                    None => plan.blockers.push(format!(
                        "{} {} does not satisfy required range {} ({}), and no offered build satisfies every required range on {}",
                        want.app,
                        existing.version.raw,
                        want.range.raw(),
                        want.reason,
                        want.app
                    )),
                }
            }
            return;
        }
        if visiting.contains(&want.app) {
            let cycle = format!("dependency cycle through {}", want.app);
            match want.kind {
                RelationKind::Required => plan.blockers.push(cycle),
                kind => plan.skipped.push(SkippedApp {
                    app_id: want.app.clone(),
                    kind,
                    reason: cycle,
                }),
            }
            return;
        }
        if visiting.len() >= MAX_OPTIONAL_DEPTH {
            let deep = format!(
                "dependency chain deeper than {MAX_OPTIONAL_DEPTH} at {}",
                want.app
            );
            match want.kind {
                RelationKind::Required => plan.blockers.push(deep),
                kind => plan.skipped.push(SkippedApp {
                    app_id: want.app.clone(),
                    kind,
                    reason: deep,
                }),
            }
            return;
        }
        if included.len() >= MAX_OPTIONAL_APPS {
            plan.blockers
                .push(format!("plan exceeds the {MAX_OPTIONAL_APPS} app cap"));
            return;
        }
        let (version, action, bytes) = match resolve(&want.app, &want.range, want.explicit) {
            Ok(resolved) => resolved,
            Err(reason) => {
                match want.kind {
                    RelationKind::Required => plan.blockers.push(reason),
                    kind => plan.skipped.push(SkippedApp {
                        app_id: want.app.clone(),
                        kind,
                        reason,
                    }),
                }
                return;
            }
        };
        // Conflict gate: a non-required app conflicting with
        // anything already included or installed is skipped;
        // a required conflict blocks.
        let mut conflicts: Vec<String> = offered_map
            .get(want.app.as_str())
            .map(|o| o.conflicts_with.clone())
            .unwrap_or_default();
        // Conflicts are symmetric: an already-included,
        // visiting, or installed app that declares a conflict
        // with this one blocks/skips it too, whatever the
        // request order. Self-conflict is a conflict.
        for other in included
            .keys()
            .map(String::as_str)
            .chain(visiting.iter().map(String::as_str))
            .chain(installed_map.keys().copied())
        {
            if offered_map
                .get(other)
                .is_some_and(|o| o.conflicts_with.iter().any(|c| c == &want.app))
                && !conflicts.iter().any(|c| c == other)
            {
                conflicts.push(other.to_string());
            }
        }
        for other in &conflicts {
            if other == &want.app
                || included.contains_key(other)
                || visiting.contains(other)
                || installed_map.contains_key(other.as_str())
            {
                let reason = format!("{} conflicts with {other}", want.app);
                match want.kind {
                    RelationKind::Required => plan.blockers.push(reason),
                    kind => plan.skipped.push(SkippedApp {
                        app_id: want.app.clone(),
                        kind,
                        reason,
                    }),
                }
                return;
            }
        }
        visiting.push(want.app.clone());
        // Expand relations, strongest first for determinism.
        let mut edges: Vec<&RangedRelation> = relations_by_app
            .get(want.app.as_str())
            .cloned()
            .unwrap_or_default();
        edges.sort_by_key(|e| (e.kind, e.dependency.clone()));
        for edge in edges {
            let take = match edge.kind {
                RelationKind::Required => true,
                RelationKind::Recommended => policy.include_recommended,
                RelationKind::Optional => policy.opt_in.contains(&edge.dependency),
            };
            if !take {
                plan.skipped.push(SkippedApp {
                    app_id: edge.dependency.clone(),
                    kind: edge.kind,
                    reason: format!(
                        "{} relation of {} not taken ({})",
                        edge.kind.label(),
                        want.app,
                        if edge.kind == RelationKind::Optional {
                            "not opted in"
                        } else {
                            "recommended relations disabled"
                        }
                    ),
                });
                continue;
            }
            let Some(range) = VersionRange::parse(&edge.range) else {
                let reason = format!(
                    "malformed range {:?} on {} -> {}",
                    edge.range, edge.app_id, edge.dependency
                );
                match edge.kind {
                    RelationKind::Required => plan.blockers.push(reason),
                    kind => plan.skipped.push(SkippedApp {
                        app_id: edge.dependency.clone(),
                        kind,
                        reason,
                    }),
                }
                continue;
            };
            visit(
                Want {
                    app: edge.dependency.clone(),
                    kind: edge.kind,
                    reason: format!(
                        "{} {} of {} ({})",
                        edge.kind.label(),
                        edge.dependency,
                        want.app,
                        edge.range
                    ),
                    range,
                    explicit: false,
                },
                relations_by_app,
                offered_map,
                installed_map,
                policy,
                resolve,
                included,
                order,
                visiting,
                wanted_ranges,
                plan,
            );
        }
        visiting.pop();
        if !want.explicit {
            wanted_ranges.entry(want.app.clone()).or_default().push((
                want.kind,
                want.range.clone(),
                want.reason.clone(),
            ));
        }
        included.insert(
            want.app.clone(),
            IncludedApp {
                app_id: want.app.clone(),
                version,
                action,
                download_bytes: bytes,
                kind: want.kind,
                reason: want.reason,
            },
        );
        order.push(want.app);
    }

    for app in requested {
        visit(
            Want {
                app: app.clone(),
                kind: RelationKind::Required,
                reason: format!("requested {app}"),
                range: VersionRange::any(),
                explicit: true,
            },
            &relations_by_app,
            &offered_map,
            &installed_map,
            policy,
            &resolve,
            &mut included,
            &mut order,
            &mut visiting,
            &mut wanted_ranges,
            &mut plan,
        );
    }

    // Budget: drop optional, then recommended, largest first.
    // Required apps are never dropped; if they alone exceed
    // the budget that is a blocker with the numbers.
    if let Some(budget) = policy.max_download_bytes {
        let total = |included: &BTreeMap<String, IncludedApp>| -> u64 {
            included.values().map(|a| a.download_bytes).sum()
        };
        for kind in [RelationKind::Optional, RelationKind::Recommended] {
            while total(&included) > budget {
                let victim = included
                    .values()
                    .filter(|a| a.kind == kind && a.download_bytes > 0)
                    .max_by(|a, b| {
                        a.download_bytes
                            .cmp(&b.download_bytes)
                            .then_with(|| a.app_id.cmp(&b.app_id))
                    })
                    .map(|a| a.app_id.clone());
                let Some(victim) = victim else { break };
                let dropped = included.remove(&victim).unwrap();
                order.retain(|id| id != &victim);
                plan.skipped.push(SkippedApp {
                    app_id: victim,
                    kind,
                    reason: format!(
                        "dropped to fit download budget ({budget} bytes); was {} bytes",
                        dropped.download_bytes
                    ),
                });
            }
        }
        if total(&included) > budget {
            plan.blockers.push(format!(
                "required apps alone download {} bytes, over the {budget} byte budget",
                total(&included)
            ));
        }
    }

    plan.included = order.iter().filter_map(|id| included.remove(id)).collect();
    plan.total_download_bytes = plan.included.iter().map(|a| a.download_bytes).sum();
    plan.blockers.sort();
    plan.blockers.dedup();
    plan
}

/// The offered catalog a signature-verified manifest
/// describes: version, size, whether the offered build
/// itself is revoked by a signed `revoked:` line, and
/// signed conflicts. This is the only honest source for
/// [`plan_optional`]'s `offered` argument; hand-building it
/// risks forgetting the revocation flag.
pub fn offered_from_manifest(manifest: &Manifest) -> Vec<OfferedApp> {
    manifest
        .entries
        .iter()
        .map(|entry| OfferedApp {
            app_id: entry.app_id.clone(),
            version: entry.version.clone(),
            size_bytes: entry.size_bytes,
            revoked: entry.offered_revoked(),
            conflicts_with: entry.conflicts_with.clone(),
        })
        .collect()
}

/// Plan requested apps against a signature-verified
/// manifest in one call: signed ranged relations (plus
/// Leap-8 `depends:` minimums as required relations, via
/// [`ranged_relations_from_manifest`]) and the manifest's
/// own offers, revocations included.
pub fn plan_from_manifest(
    requested: &[String],
    manifest: &Manifest,
    installed: &[(String, Version)],
    policy: &OptionalPolicy,
) -> OptionalPlan {
    plan_optional(
        requested,
        &ranged_relations_from_manifest(manifest),
        &offered_from_manifest(manifest),
        installed,
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }
    fn matches(range: &str, version: &str) -> bool {
        VersionRange::parse(range).unwrap().matches(&v(version))
    }

    #[test]
    fn range_forms() {
        assert!(matches("*", "9.9.9"));
        assert!(!matches("*", "9.9.9-beta"));
        assert!(matches("1.2.3", "1.2.3"));
        assert!(!matches("1.2.3", "1.2.4"));
        assert!(matches("1.2", "1.2.9"));
        assert!(!matches("1.2", "1.3.0"));
        assert!(matches("1.x", "1.9.0"));
        assert!(matches("^1.2.3", "1.9.0"));
        assert!(!matches("^1.2.3", "2.0.0"));
        assert!(matches("^0.2.3", "0.2.9"));
        assert!(!matches("^0.2.3", "0.3.0"));
        assert!(matches("^0.0.3", "0.0.3"));
        assert!(!matches("^0.0.3", "0.0.4"));
        assert!(matches("~1.2.3", "1.2.9"));
        assert!(!matches("~1.2.3", "1.3.0"));
        assert!(matches("~1", "1.9.0"));
        assert!(!matches("~1", "2.0.0"));
        assert!(matches(">=1.2.0 <2.0.0", "1.5.0"));
        assert!(!matches(">=1.2.0 <2.0.0", "2.0.0"));
        assert!(matches("1.2.3 - 2.3", "2.3.9"));
        assert!(!matches("1.2.3 - 2.3", "2.4.0"));
        assert!(matches("<1.0.0 || >=2.0.0", "2.1.0"));
        assert!(!matches("<1.0.0 || >=2.0.0", "1.5.0"));
        assert!(matches("!=1.2.3", "1.2.4"));
        assert!(matches(">1.2", "1.3.0"));
        assert!(!matches(">1.2", "1.2.9"));
        assert!(matches("<=1.2", "1.2.9"));
        // Prerelease gate.
        assert!(!matches(">=1.0.0", "2.0.0-beta"));
        assert!(matches(">=2.0.0-alpha", "2.0.0-beta"));
        assert!(!matches(">=2.0.0-alpha", "2.0.1-beta"));
        assert!(VersionRange::parse("").is_none());
        assert!(VersionRange::parse(">=*").is_none());
        assert!(VersionRange::parse("banana").is_none());
        assert_eq!(
            VersionRange::parse("^1.2.3").unwrap().canonical(),
            ">=1.2.3 <2.0.0"
        );
    }

    fn offer(app: &str, version: &str, bytes: u64) -> OfferedApp {
        OfferedApp {
            app_id: app.into(),
            version: v(version),
            size_bytes: bytes,
            revoked: false,
            conflicts_with: vec![],
        }
    }
    fn rel(app: &str, dep: &str, kind: RelationKind, range: &str) -> RangedRelation {
        RangedRelation {
            app_id: app.into(),
            dependency: dep.into(),
            kind,
            range: range.into(),
        }
    }

    #[test]
    fn proof51_duplicate_offered_or_installed_is_a_blocker_not_last_wins() {
        // A revoked offer followed by a clean duplicate must
        // not silently resolve to the clean one.
        let mut revoked = offer("editor", "2.0.0", 100);
        revoked.revoked = true;
        let offered = vec![revoked, offer("editor", "2.0.0", 100)];
        let plan = plan_optional(
            &["editor".into()],
            &[],
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(!plan.can_proceed(), "{}", plan.summary());
        assert!(
            plan.blockers.iter().any(|b| b.contains("duplicate")),
            "{:?}",
            plan.blockers
        );
        // Conflicting duplicate installed records likewise.
        let offered = vec![offer("editor", "2.0.0", 100)];
        let plan = plan_optional(
            &["editor".into()],
            &[],
            &offered,
            &[("editor".into(), v("1.0.0")), ("editor".into(), v("3.0.0"))],
            &OptionalPolicy::new(),
        );
        assert!(!plan.can_proceed(), "{}", plan.summary());
        // Case-variant duplicates are the same app.
        let offered = vec![offer("editor", "2.0.0", 100), offer("EDITOR", "2.0.0", 100)];
        let plan = plan_optional(
            &["editor".into()],
            &[],
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(!plan.can_proceed(), "{}", plan.summary());
    }

    #[test]
    fn proof51_range_syntax_and_conflicts_are_not_false_ready() {
        // Comma-only is not `*`; trailing components after a
        // wildcard are not silently truncated.
        assert!(VersionRange::parse(",").is_none());
        assert!(VersionRange::parse(",,").is_none());
        assert!(VersionRange::parse(">=1.0.0,").is_none());
        assert!(VersionRange::parse("1.x.999").is_none());
        assert!(VersionRange::parse("1.2.x.4").is_none());
        assert!(VersionRange::parse("vvv1.2.3").is_none());
        // Conflicts are symmetric and self-conflict blocks,
        // regardless of request order.
        let mut a = offer("a", "1.0.0", 10);
        a.conflicts_with = vec!["b".into()];
        let offered = vec![a, offer("b", "1.0.0", 10)];
        for requested in [["a", "b"], ["b", "a"]] {
            let plan = plan_optional(
                &requested.map(String::from),
                &[],
                &offered,
                &[],
                &OptionalPolicy::new(),
            );
            assert!(!plan.can_proceed(), "{requested:?}: {}", plan.summary());
        }
        let mut selfish = offer("a", "1.0.0", 10);
        selfish.conflicts_with = vec!["a".into()];
        let plan = plan_optional(&["a".into()], &[], &[selfish], &[], &OptionalPolicy::new());
        assert!(!plan.can_proceed(), "{}", plan.summary());
    }

    #[test]
    fn optional_recommended_required_discipline() {
        let offered = vec![
            offer("editor", "2.0.0", 100),
            offer("spell", "1.5.0", 10),
            offer("themes", "3.0.0", 50),
            offer("linter", "0.9.0", 10),
        ];
        let relations = vec![
            rel("editor", "spell", RelationKind::Required, "^1.0.0"),
            rel("editor", "themes", RelationKind::Optional, "*"),
            rel("editor", "linter", RelationKind::Recommended, ">=1.0.0"),
        ];
        // linter is out of range: recommended skips with a
        // reason; themes not opted in: skipped.
        let plan = plan_optional(
            &["editor".into()],
            &relations,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(plan.can_proceed(), "{}", plan.summary());
        let ids: Vec<&str> = plan.included.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, ["spell", "editor"]); // dependency first
        assert_eq!(plan.skipped.len(), 2);
        assert!(plan.skipped.iter().any(|s| s.app_id == "linter"));
        // Opting in pulls themes.
        let mut policy = OptionalPolicy::new();
        policy.opt_in.insert("themes".into());
        let plan = plan_optional(&["editor".into()], &relations, &offered, &[], &policy);
        assert!(plan.included.iter().any(|a| a.app_id == "themes"));
        // Required out of range blocks.
        let bad = vec![rel("editor", "linter", RelationKind::Required, ">=1.0.0")];
        let plan = plan_optional(
            &["editor".into()],
            &bad,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(!plan.blockers.is_empty());
        // Installed in range satisfies without download.
        let plan = plan_optional(
            &["editor".into()],
            &relations[..1],
            &offered,
            &[("spell".into(), v("1.2.0"))],
            &OptionalPolicy::new(),
        );
        let spell = plan.included.iter().find(|a| a.app_id == "spell").unwrap();
        assert_eq!(spell.action, InclusionAction::AlreadySatisfied);
        assert_eq!(spell.download_bytes, 0);
    }

    #[test]
    fn budget_drops_optional_then_recommended_never_required() {
        let offered = vec![
            offer("app", "1.0.0", 100),
            offer("rec", "1.0.0", 80),
            offer("opt", "1.0.0", 60),
        ];
        let relations = vec![
            rel("app", "rec", RelationKind::Recommended, "*"),
            rel("app", "opt", RelationKind::Optional, "*"),
        ];
        let mut policy = OptionalPolicy::new();
        policy.opt_in.insert("opt".into());
        policy.max_download_bytes = Some(150);
        let plan = plan_optional(&["app".into()], &relations, &offered, &[], &policy);
        assert!(plan.can_proceed(), "{}", plan.summary());
        assert!(plan.total_download_bytes <= 150);
        assert!(plan.included.iter().any(|a| a.app_id == "app"));
        assert!(plan
            .skipped
            .iter()
            .any(|s| s.reason.contains("download budget")));
        // Required alone over budget blocks.
        policy.max_download_bytes = Some(50);
        let plan = plan_optional(&["app".into()], &relations, &offered, &[], &policy);
        assert!(!plan.blockers.is_empty());
    }

    #[test]
    fn cycles_and_conflicts() {
        let offered = vec![offer("a", "1.0.0", 1), offer("b", "1.0.0", 1)];
        let relations = vec![
            rel("a", "b", RelationKind::Required, "*"),
            rel("b", "a", RelationKind::Required, "*"),
        ];
        let plan = plan_optional(
            &["a".into()],
            &relations,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(plan.blockers.iter().any(|b| b.contains("cycle")));
        // Recommended conflict skips instead of blocking.
        let mut conflicting = offer("c", "1.0.0", 1);
        conflicting.conflicts_with = vec!["a".into()];
        let offered = vec![offer("a", "1.0.0", 1), conflicting];
        let relations = vec![rel("a", "c", RelationKind::Recommended, "*")];
        let plan = plan_optional(
            &["a".into()],
            &relations,
            &offered,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(plan.can_proceed(), "{}", plan.summary());
        assert!(plan.skipped.iter().any(|s| s.reason.contains("conflicts")));
    }
    #[test]
    fn signed_text_is_canonical_and_strict() {
        let r = VersionRange::parse("^1.2.3").unwrap();
        assert_eq!(r.signed_text(), ">=1.2.3,<2.0.0");
        assert_eq!(
            VersionRange::parse_signed_text(">=1.2.3,<2.0.0")
                .unwrap()
                .canonical(),
            ">=1.2.3 <2.0.0"
        );
        assert_eq!(VersionRange::parse("*").unwrap().signed_text(), "*");
        assert_eq!(
            VersionRange::parse(">=1.0.0 <2.0.0 || =3.0.0")
                .unwrap()
                .signed_text(),
            ">=1.0.0,<2.0.0;=3.0.0"
        );
        // Non-canonical spellings refused in signed lines.
        for bad in [
            "^1.2.3",
            ">= 1.2.3",
            ">=1.2",
            "",
            ">=1.2.3|<2.0.0",
            "1.2.3 - 2.0.0",
        ] {
            assert!(VersionRange::parse_signed_text(bad).is_none(), "{bad}");
        }
        let rel = SignedRangeRelation::new("com.example.runtime", RelationKind::Required, "^1.2.3")
            .unwrap();
        assert_eq!(rel.range, ">=1.2.3,<2.0.0");
        assert_eq!(rel.label(), "required com.example.runtime >=1.2.3 <2.0.0");
        assert!(SignedRangeRelation::new("x", RelationKind::Optional, "bogus!!").is_none());
        assert_eq!(
            RelationKind::from_token("recommended"),
            Some(RelationKind::Recommended)
        );
        assert_eq!(RelationKind::from_token("wanted"), None);
    }

    #[test]
    fn manifest_adapters_carry_revocation_and_relations() {
        use crate::{Manifest, ManifestEntry, RevokedVersion};
        let entry = |app_id: &str, version: &str| ManifestEntry {
            app_id: app_id.into(),
            version: v(version),
            size_bytes: 10,
            sha256_hex: "0".repeat(64),
            url: "https://example.invalid/app.zip".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        };
        let mut files = entry("com.example.files", "1.0.0");
        files.range_relations =
            vec![
                SignedRangeRelation::new("com.example.runtime", RelationKind::Required, "^2.0.0")
                    .unwrap(),
            ];
        let mut runtime = entry("com.example.runtime", "2.1.0");
        runtime.revoked = vec![RevokedVersion {
            version: v("2.1.0"),
            reason: "bad build".into(),
        }];
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![files, runtime],
        };
        let offered = offered_from_manifest(&manifest);
        assert_eq!(offered.len(), 2);
        assert!(!offered[0].revoked);
        assert!(offered[1].revoked, "signed revocation must ride the offer");
        // Required relation on a revoked offer blocks the plan
        // instead of silently including the revoked build.
        let plan = plan_from_manifest(
            &["com.example.files".to_string()],
            &manifest,
            &[],
            &OptionalPolicy::new(),
        );
        assert!(
            !plan.blockers.is_empty()
                || plan
                    .included
                    .iter()
                    .all(|a| a.app_id != "com.example.runtime"),
            "{plan:?}"
        );
    }
    #[test]
    fn intersect_matches_exactly_both_inputs() {
        let a = VersionRange::parse("^1.2.0 || ^2.0.0").unwrap();
        let b = VersionRange::parse(">=1.5.0 <2.5.0").unwrap();
        let both = a.intersect(&b).unwrap();
        for text in [
            "1.2.0", "1.5.0", "1.9.9", "2.0.0", "2.4.9", "2.5.0", "3.0.0", "0.9.0",
        ] {
            let version = v(text);
            assert_eq!(
                both.matches(&version),
                a.matches(&version) && b.matches(&version),
                "{text} vs {}",
                both.canonical()
            );
        }
        assert!(both.is_signable());
        // Signed round-trip keeps the meaning.
        let reparsed = VersionRange::parse_signed_text(&both.signed_text()).unwrap();
        assert_eq!(reparsed.canonical(), both.canonical());
    }

    #[test]
    fn intersect_preserves_prerelease_gates() {
        // The trap: merged comparators name a 2.0.0 prerelease,
        // but the first range admits no prereleases at all.
        let a = VersionRange::parse(">=1.0.0").unwrap();
        let b = VersionRange::parse(">=2.0.0-beta <2.0.0").unwrap();
        let both = a.intersect(&b).unwrap();
        assert!(!both.matches(&v("2.0.0-beta.1")));
        assert!(!both.is_signable(), "gate would be lost in signed text");
        // When both sides admit the same triple, it survives.
        let c = VersionRange::parse(">=1.0.0-alpha <3.0.0").unwrap();
        let d = VersionRange::parse(">=2.0.0-beta <2.0.0").unwrap();
        // c admits only 1.0.0 prereleases, so 2.0.0-beta.1 is out.
        assert!(!c.intersect(&d).unwrap().matches(&v("2.0.0-beta.1")));
        let e = VersionRange::parse(">=2.0.0-alpha <3.0.0").unwrap();
        assert!(e.intersect(&d).unwrap().matches(&v("2.0.0-beta.1")));
    }

    #[test]
    fn intersect_refuses_unbounded_cross_products() {
        let many = (0..16)
            .map(|i| format!("={i}.0.0"))
            .collect::<Vec<_>>()
            .join(" || ");
        let a = VersionRange::parse(&many).unwrap();
        assert!(a.intersect(&a).is_none(), "16x16 exceeds the cap");
        assert!(a.intersect(&VersionRange::any()).is_some());
    }

    #[test]
    fn extremal_satisfying_and_mismatch_explanation() {
        let range = VersionRange::parse("^1.2.0").unwrap();
        let catalog: Vec<Version> = ["1.1.0", "1.2.0", "1.9.0", "2.0.0", "1.10.0-beta"]
            .iter()
            .map(|t| v(t))
            .collect();
        assert_eq!(range.max_satisfying(&catalog).unwrap().raw, "1.9.0");
        assert_eq!(range.min_satisfying(&catalog).unwrap().raw, "1.2.0");
        assert!(range.max_satisfying(&[]).is_none());
        assert!(range.explain_mismatch(&v("1.5.0")).is_none());
        let why = range.explain_mismatch(&v("2.0.0")).unwrap();
        assert!(why.contains("<2.0.0"), "{why}");
        let why = range.explain_mismatch(&v("1.10.0-beta")).unwrap();
        assert!(why.contains("prerelease"), "{why}");
    }

    #[test]
    fn empty_ranges_are_decided_exactly() {
        for text in [
            ">=2.0.0 <1.0.0",
            ">1.0.0 <=1.0.0",
            "=1.0.0 !=1.0.0",
            "=1.0.0 =2.0.0",
            ">=1.0.0 <1.0.3 !=1.0.0 !=1.0.1 !=1.0.2",
            // Between a prerelease and its immediate successor
            // there is no version at all.
            ">1.0.0-alpha <1.0.0-alpha.0",
            // Only release in the interval is excluded, and
            // the prereleases that would fill it are
            // gate-excluded (no comparator names one).
            ">=1.0.0 <1.0.1 !=1.0.0",
            "<0.0.0",
            ">=1.0.0 <=1.0.0-beta",
        ] {
            assert!(VersionRange::parse(text).unwrap().is_empty(), "{text}");
        }
        for text in [
            "*",
            ">=1.0.0 <1.0.3 !=1.0.0 !=1.0.1",
            ">1.0.0-alpha <1.0.0",
            ">=1.0.0-alpha <1.0.0 !=1.0.0-alpha !=1.0.0-alpha.0",
            "<0.0.0-0 || =0.0.0",
            ">=2.0.0 <1.0.0 || ^1.0.0",
            "!=1.0.0",
            ">1.0.0-alpha.0 <1.0.0-alpha.1",
        ] {
            assert!(!VersionRange::parse(text).unwrap().is_empty(), "{text}");
        }
        // Intersection of disjoint ranges is empty, and says so.
        let both = VersionRange::parse("^1.0.0")
            .unwrap()
            .intersect(&VersionRange::parse("^2.0.0").unwrap())
            .unwrap();
        assert!(both.is_empty(), "{}", both.canonical());
    }

    #[test]
    fn simplify_and_union_preserve_meaning() {
        let catalog: Vec<Version> = [
            "0.0.0",
            "0.9.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0",
            "1.2.3",
            "1.5.0-beta",
            "1.5.0",
            "2.0.0-beta.1",
            "2.0.0",
            "3.0.0",
        ]
        .iter()
        .map(|t| v(t))
        .collect();
        for text in [
            ">=0.5.0 >=1.0.0 <3.0.0 <2.0.0 !=0.1.0 !=1.5.0",
            ">=1.0.0-alpha >=0.5.0 <2.0.0",
            "=1.2.3 >=1.0.0 <2.0.0 !=1.5.0",
            ">=2.0.0 <1.0.0 || ^1.0.0 || ^1.0.0",
            ">=2.0.0 <1.0.0",
            "*",
            "!=1.5.0-beta >=1.0.0",
            // The weaker bound carries a gate triple; simplify
            // must keep a carrier for it or 1.0.0 prereleases
            // would change sides.
            ">=2.0.0-beta >=1.0.0-alpha <3.0.0",
        ] {
            let range = VersionRange::parse(text).unwrap();
            let simplified = range.simplify();
            for version in &catalog {
                assert_eq!(
                    simplified.matches(version),
                    range.matches(version),
                    "{text} simplified to {} vs {}",
                    simplified.canonical(),
                    version.raw
                );
            }
            assert_eq!(simplified.is_empty(), range.is_empty(), "{text}");
            assert!(
                simplified.is_signable(),
                "{text} -> {}",
                simplified.canonical()
            );
            // Simplifying again changes nothing.
            assert_eq!(simplified.simplify().canonical(), simplified.canonical());
        }
        assert_eq!(
            VersionRange::parse(">=0.5.0 >=1.0.0 <3.0.0 <2.0.0 !=0.1.0")
                .unwrap()
                .simplify()
                .canonical(),
            ">=1.0.0 <2.0.0"
        );
        assert_eq!(
            VersionRange::parse(">=2.0.0 <1.0.0")
                .unwrap()
                .simplify()
                .canonical(),
            ">=0.0.0 <0.0.0"
        );
        // Union matches either side, gates included.
        let a = VersionRange::parse("^1.0.0").unwrap();
        let b = VersionRange::parse(">=2.0.0-beta <2.0.0").unwrap();
        let either = a.union(&b).unwrap();
        for version in &catalog {
            assert_eq!(
                either.matches(version),
                a.matches(version) || b.matches(version),
                "{}",
                version.raw
            );
        }
        // Union with an empty range is the other side.
        let empty = VersionRange::parse(">=2.0.0 <1.0.0").unwrap();
        assert_eq!(
            a.union(&empty).unwrap().canonical(),
            a.simplify().canonical()
        );
    }
}

/// Issue #772: an edge corpus pinning `VersionRange` parsing and
/// matching — prerelease ordering, caret/tilde/wildcard forms,
/// empty and whitespace input, overflowing components and
/// non-ASCII input — plus total-order sanity for `Version`.
#[cfg(test)]
mod edge_corpus {
    use super::*;

    const MAX: &str = "18446744073709551615";

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("test version {s:?} must parse"))
    }

    /// The only spellings that may produce the any-range.
    const ANY_SPELLINGS: [&str; 7] = ["*", "x", "X", "^*", "~*", "^x", "~x"];

    /// Deterministic xorshift64*; no wall clock, no OS entropy.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    /// (range, version, expected match).
    const MATCH_CASES: &[(&str, &str, bool)] = &[
        // Prerelease ordering (semver 2.0 section 11 chain).
        (">=1.0.0-alpha <1.0.0", "1.0.0-alpha.1", true),
        (">=1.0.0-alpha.1 <1.0.0", "1.0.0-alpha", false),
        (">1.0.0-alpha.1", "1.0.0-alpha.beta", true),
        (">1.0.0-alpha.beta", "1.0.0-beta", true),
        (">1.0.0-beta.2", "1.0.0-beta.11", true),
        ("<1.0.0-beta.11", "1.0.0-beta.2", true),
        (">1.0.0-rc.1", "1.0.0", true),
        ("<1.0.0-rc.1", "1.0.0-beta", true),
        (">=1.0.0-0", "1.0.0-alpha", true),
        (">1.0.0-alpha", "1.0.0-0", false),
        (
            ">1.0.0-99999999999999999999",
            "1.0.0-100000000000000000000",
            true,
        ),
        // Prerelease gate: only a set naming the same triple.
        ("<1.0.0", "1.0.0-rc.1", false),
        ("*", "0.0.0-0", false),
        (">=0.0.0", "0.0.1-alpha", false),
        ("^1.2.3-beta.2", "1.2.3-beta.10", true),
        ("^1.2.3-beta.2", "1.2.4-beta", false),
        ("^1.2.3-beta.2", "1.2.4", true),
        ("~1.2.3-rc.1", "1.2.3-rc.0", false),
        ("1.2.3-beta", "1.2.3-beta", true),
        ("=1.2.3-beta", "1.2.3-beta.0", false),
        ("1.0.0-alpha - 1.0.0", "1.0.0-beta", true),
        // Caret, tilde and wildcard forms.
        ("^0.0", "0.0.9", true),
        ("^0.0", "0.1.0", false),
        ("^0", "0.9.9", true),
        ("^0", "1.0.0", false),
        ("^1.x", "1.9.0", true),
        ("^1.x", "2.0.0", false),
        ("~1.2", "1.2.99", true),
        ("~1.2", "1.3.0", false),
        ("~0.0.1", "0.0.9", true),
        ("~1.2.x", "1.2.5", true),
        ("1.*", "1.0.0", true),
        ("1.*", "2.0.0", false),
        ("1.2.X", "1.2.7", true),
        ("X", "3.0.0", true),
        ("=1.2", "1.2.5", true),
        ("=1.2", "1.3.0", false),
        ("<=1", "1.99.0", true),
        ("<=1", "2.0.0", false),
        (">1", "2.0.0", true),
        (">1", "1.99.99", false),
        ("v1.2.3", "1.2.3", true),
        ("1.2.3 - 2", "2.99.0", true),
        ("1.2.3 - 2", "3.0.0", false),
        (">=1.0.0, <2.0.0", "1.5.0", true),
        ("!=1.0.0 >=1.0.0", "1.0.0", false),
        // Surrounding and repeated ASCII whitespace.
        ("  \t^1.0.0\n ", "1.4.0", true),
        (">=1.0.0    <2.0.0", "1.0.0", true),
        // Components at the u64 edge stay exact.
        ("18446744073709551615.0.0", "18446744073709551615.0.0", true),
        (
            ">=18446744073709551615.18446744073709551615.18446744073709551615",
            "18446744073709551615.18446744073709551615.18446744073709551615",
            true,
        ),
        ("^18446744073709551614", "18446744073709551614.5.0", true),
        ("^18446744073709551614", "18446744073709551615.0.0", false),
    ];

    #[test]
    fn match_corpus_pins_expected_results() {
        for (range, version, expected) in MATCH_CASES {
            let parsed =
                VersionRange::parse(range).unwrap_or_else(|| panic!("{range:?} must parse"));
            assert_eq!(
                parsed.matches(&v(version)),
                *expected,
                "{range:?} vs {version} (canonical {})",
                parsed.canonical()
            );
        }
    }

    /// Inputs that must be refused (`None`), never a range.
    fn error_cases() -> Vec<String> {
        let mut cases: Vec<String> = [
            // Empty and whitespace-only.
            "",
            " ",
            "\t\n\r",
            // Structural junk.
            "||",
            "1.0.0 ||",
            "|| 1.0.0",
            "1.0.0 || || 2.0.0",
            "=",
            ">=",
            "^",
            "~",
            ">= 1.0.0",
            "!=1.2",
            "!=*",
            "<x",
            "1.0.0 - ",
            "* - 2.0.0",
            "1.0.0 - *",
            "1.0.0 -2.0.0",
            "1 .0.0",
            // Wildcards that are not one of the explicit spellings.
            "x.x",
            "*.*.*",
            "v*",
            "*,*",
            "* *",
            "^*,",
            // Malformed versions.
            "vv1.0.0",
            "V1.0.0",
            "-1.0.0",
            "1.2-beta",
            "1.2.x-beta",
            "1.2.3-",
            "1.2.3-beta..1",
            "1.2.3-01",
            "01.2.3",
            "1.02.3",
            "1.2.3.4",
            "1.2.3+build",
            "1.2.3-beta+exp",
            // Overflowing components and bumps past u64::MAX.
            "18446744073709551616.0.0",
            "1.18446744073709551616",
            "^18446744073709551615",
            "~1.18446744073709551615.0",
            ">18446744073709551615",
            "<=1.18446744073709551615",
            "=18446744073709551615.18446744073709551615",
            "1.0.0 - 18446744073709551615",
            "18446744073709551615.x",
            // Non-ASCII: digits, operators, identifiers, marks.
            "\u{FF11}.\u{FF12}.\u{FF13}",
            "\u{0661}.\u{0662}.\u{0663}",
            "1.2.3-\u{03B2}eta",
            "\u{2265}1.0.0",
            "^1.0.0\u{0301}",
            "\u{FEFF}1.0.0",
            "*\u{200B}",
            "1.0.0 \u{2013} 2.0.0",
            // Non-ASCII whitespace must not be trimmed or split
            // into a valid (or match-everything) range.
            "\u{3000}*",
            "\u{A0}*\u{A0}",
            "x\u{85}",
            "1.0.0\u{3000}",
            ">=1.0.0\u{2003}<2.0.0",
            "^1.0.0\u{A0}||\u{A0}^2.0.0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Length and count caps.
        cases.push("1".repeat(65));
        cases.push(format!(">=1.0.0{}", " ".repeat(MAX_RANGE_TEXT_LEN)) + "<2.0.0");
        cases.push(
            (0..=MAX_RANGE_ALTERNATIVES)
                .map(|i| format!("={i}.0.0"))
                .collect::<Vec<_>>()
                .join(" || "),
        );
        cases.push(
            (0..=MAX_RANGE_COMPARATORS)
                .map(|i| format!("!={i}.0.0"))
                .collect::<Vec<_>>()
                .join(" "),
        );
        cases
    }

    #[test]
    fn error_corpus_is_refused() {
        let accepted: Vec<(String, String)> = error_cases()
            .into_iter()
            .filter_map(|text| VersionRange::parse(&text).map(|r| (text, r.canonical())))
            .collect();
        assert!(accepted.is_empty(), "must be refused: {accepted:?}");
    }

    #[test]
    fn corpus_meets_the_size_floor() {
        assert!(MATCH_CASES.len() + error_cases().len() >= 40);
    }

    #[test]
    fn caps_are_inclusive_limits_not_off_by_one() {
        let alts = (0..MAX_RANGE_ALTERNATIVES)
            .map(|i| format!("={i}.0.0"))
            .collect::<Vec<_>>()
            .join(" || ");
        assert!(VersionRange::parse(&alts).is_some());
        let comps = (0..MAX_RANGE_COMPARATORS)
            .map(|i| format!("!={i}.0.0"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(VersionRange::parse(&comps).is_some());
    }

    #[test]
    fn match_everything_needs_an_explicit_spelling() {
        // Each explicit spelling really is the any-range.
        for text in ANY_SPELLINGS {
            assert!(VersionRange::parse(text).unwrap().is_any(), "{text}");
        }
        // Near misses that a typo or a stripped field could
        // produce are errors, not `*`.
        for text in [
            "",
            " ",
            ",",
            ",,",
            "||",
            "^",
            "~",
            "v",
            "*.*",
            "x.x.x",
            "**",
            "^^*",
            "~^*",
            "\u{3000}",
            "\u{3000}*",
            "* ,",
            "=*",
            ">=*",
            "<*",
        ] {
            let parsed = VersionRange::parse(text);
            assert!(
                parsed.as_ref().is_none_or(|r| !r.is_any()),
                "{text:?} silently became {:?}",
                parsed.map(|r| r.canonical())
            );
        }
        // Seeded fuzz over near-miss fragments: whatever parses
        // to the any-range is spelled, alternative by
        // alternative, as one of the explicit forms; nothing
        // non-ASCII parses at all; nothing panics.
        let fragments = [
            "*", "x", "X", "^", "~", ">=", "<", "<=", ">", "=", "!=", "v", "0", "1", "2", ".", "-",
            " ", " ", "||", ",", " - ", "beta", "0", MAX, "\u{3000}", "\u{A0}", "\t", "\u{FF11}",
        ];
        let probes: Vec<Version> = ["0.0.0", "1.0.0", "1.2.3-beta", "2.5.0"]
            .iter()
            .map(|t| v(t))
            .collect();
        let mut rng = Rng(0x772_0772_0772_0772);
        let mut parsed_count = 0;
        for _ in 0..20_000 {
            let len = 1 + rng.next() % 6;
            let text: String = (0..len).map(|_| rng.pick(&fragments)).collect();
            let Some(range) = VersionRange::parse(&text) else {
                continue;
            };
            parsed_count += 1;
            assert!(text.is_ascii(), "non-ASCII {text:?} parsed");
            if range.is_any() {
                for alt in text.trim().split("||") {
                    assert!(
                        ANY_SPELLINGS.contains(&alt.trim()),
                        "{text:?} is the any-range without an explicit spelling"
                    );
                }
            }
            // Every API stays total on whatever parsed.
            let _ = range.canonical();
            let _ = range.signed_text();
            let _ = range.is_empty();
            let simplified = range.simplify();
            for probe in &probes {
                assert_eq!(simplified.matches(probe), range.matches(probe), "{text:?}");
                let _ = range.explain_mismatch(probe);
            }
        }
        assert!(parsed_count > 100, "fuzz too narrow: {parsed_count}");
    }

    fn random_version(rng: &mut Rng) -> String {
        let parts = ["0", "1", "2", MAX];
        let ids = [
            "alpha",
            "beta",
            "rc",
            "0",
            "1",
            "2",
            "11",
            "a-b",
            "99999999999999999999",
        ];
        let mut text = format!(
            "{}.{}.{}",
            rng.pick(&parts),
            rng.pick(&parts),
            rng.pick(&parts)
        );
        let pre = rng.next() % 4;
        for i in 0..pre {
            text.push(if i == 0 { '-' } else { '.' });
            text.push_str(rng.pick(&ids));
        }
        text
    }

    /// `n` distinct-draw versions that fit `Version`'s 64-byte cap.
    fn random_versions(rng: &mut Rng, n: usize) -> Vec<Version> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if let Some(version) = Version::parse(&random_version(rng)) {
                out.push(version);
            }
        }
        out
    }

    #[test]
    fn version_order_is_a_total_order() {
        let mut rng = Rng(0x0000_0772_dead_beef);
        let versions = random_versions(&mut rng, 60);
        for a in &versions {
            assert_eq!(a.cmp(a), std::cmp::Ordering::Equal, "{a}");
            for b in &versions {
                // Antisymmetry, and Eq agrees with Ord.
                assert_eq!(a.cmp(b), b.cmp(a).reverse(), "{a} vs {b}");
                assert_eq!(a == b, a.cmp(b) == std::cmp::Ordering::Equal);
                for c in &versions {
                    // Transitivity.
                    if a <= b && b <= c {
                        assert!(a <= c, "{a} <= {b} <= {c} but not {a} <= {c}");
                    }
                }
            }
        }
        let mut sorted = versions.clone();
        sorted.sort();
        assert!(sorted.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn comparator_matching_agrees_with_version_order() {
        let mut rng = Rng(0x0772_cafe_f00d_0001);
        let versions = random_versions(&mut rng, 40);
        for bound in &versions {
            for (op, holds) in [
                (
                    ">=",
                    std::cmp::Ordering::is_ge as fn(std::cmp::Ordering) -> bool,
                ),
                (">", std::cmp::Ordering::is_gt),
                ("<=", std::cmp::Ordering::is_le),
                ("<", std::cmp::Ordering::is_lt),
                ("=", std::cmp::Ordering::is_eq),
            ] {
                let range = VersionRange::parse(&format!("{op}{}", bound.raw)).unwrap();
                for candidate in &versions {
                    let gated = candidate.prerelease.is_empty()
                        || (!bound.prerelease.is_empty() && candidate.parts == bound.parts);
                    assert_eq!(
                        range.matches(candidate),
                        holds(candidate.cmp(bound)) && gated,
                        "{op}{bound} vs {candidate}"
                    );
                }
            }
        }
    }
}
