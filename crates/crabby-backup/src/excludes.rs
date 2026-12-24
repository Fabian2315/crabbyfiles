//! Path-aware exclude patterns for backup jobs.
//!
//! Until this module, an exclude pattern was only an exact file
//! name or a `*.suffix` file-name test, and it was only ever
//! applied to files and symlinks: a directory named `target` or
//! `node_modules` in the exclude list (the demo Projects job has
//! always listed `target`) did not stop its contents being
//! scanned, hashed and backed up. Patterns are now a small,
//! documented glob language, evaluated against the path of each
//! entry *relative to its source root* (POSIX separators), for
//! directories as well as files and links:
//!
//! - `*.tmp`, `.DS_Store`, `target` — no `/`: matches the entry
//!   name at any depth (the historical meaning, kept). A matching
//!   directory is pruned: its whole subtree is skipped, it is not
//!   recorded in the manifest, and it counts once in
//!   `skipped_excluded` (its contents are not counted one by one).
//! - `build/output`, `docs/*.md` — contains `/`: matches that
//!   relative path starting at any depth, so `docs/*.md` also
//!   matches `notes/docs/x.md`.
//! - `/build/output` — leading `/` anchors the pattern to the
//!   source root: only the top-level `build/output` matches.
//! - `build/` — trailing `/` matches directories only. A symlink
//!   to a directory is not a directory here (links are never
//!   followed), so `link/` does not exclude a link named `link`.
//! - `**` as a whole segment matches zero or more path segments:
//!   `**/cache`, `build/**`, `a/**/b`. `**` inside a segment
//!   (`a**`) is rejected, not silently reinterpreted.
//! - Within a segment, `*` matches any run of characters, `?`
//!   exactly one, and `[...]` a character class with ranges
//!   (`[a-z]`, `[!0-9]`). Matching is case-sensitive on every
//!   platform, as the old exact-name test was. A backslash is a
//!   literal character, except a leading `\!`, which names a file
//!   whose name really starts with `!`.
//! - `!pattern` re-includes: patterns are evaluated in order and
//!   the *last* pattern matching an entry — or any ancestor
//!   directory of it — decides. So `build/` followed by
//!   `!build/keep.txt` backs up `keep.txt` and nothing else under
//!   `build`, while the reverse order excludes everything. An
//!   excluded directory is only pruned outright when no later
//!   negation could re-include something at or under it;
//!   otherwise the scan descends and decides entry by entry, and
//!   the directory is recorded only if something under it is
//!   actually kept (an excluded directory that keeps nothing is
//!   not recreated empty on restore, unlike a directory whose
//!   contents were individually excluded).
//!
//! The source root itself is never excluded by a pattern (it was
//! chosen explicitly); patterns apply to its contents, separately
//! for each source. A source that is a single file or symlink is
//! evaluated by its file name, as before. Empty segments
//! (`a//b`), `.`/`..` segments, unterminated character classes
//! and control characters are rejected when the job is validated,
//! so a malformed pattern fails the jobs file / `--add-job`
//! instead of silently matching nothing.

use crate::Result;

/// Longest pattern a job may carry; real patterns are short, and
/// the bound keeps the matchers' tables small by construction.
pub const MAX_EXCLUDE_PATTERN_LEN: usize = 1024;
/// Most `/`-separated segments a pattern may carry.
pub const MAX_EXCLUDE_SEGMENTS: usize = 64;
/// Most patterns one set may carry (matches the job-level cap;
/// enforced here too so direct library callers are bounded).
pub const MAX_EXCLUDE_PATTERNS: usize = 1_024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Glob(Vec<Token>),
    /// `**`: zero or more whole path segments.
    DoubleStar,
}

/// One parsed exclude pattern. Construct via [`ExcludeSet`];
/// the original text stays on the job for the jobs file / UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludePattern {
    /// Original author text, kept so decisions and diagnostics
    /// can name the exact pattern that decided an entry.
    raw: String,
    negated: bool,
    dir_only: bool,
    /// Leading `/`: match from the source root only.
    anchored: bool,
    /// No `/` in the pattern: match the entry name at any depth.
    basename: bool,
    segments: Vec<Segment>,
}

/// A job's parsed exclude list, in author order (last match wins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExcludeSet {
    patterns: Vec<ExcludePattern>,
}

impl ExcludeSet {
    /// Parse and validate every pattern. The error names the
    /// offending pattern so a jobs-file author can find it.
    pub fn parse_all(patterns: &[String]) -> Result<Self> {
        if patterns.len() > MAX_EXCLUDE_PATTERNS {
            return Err(crate::BackupError::Invalid(format!(
                "more than {MAX_EXCLUDE_PATTERNS} exclude patterns"
            )));
        }
        let mut parsed = Vec::with_capacity(patterns.len());
        for raw in patterns {
            parsed.push(ExcludePattern::parse(raw).map_err(|why| {
                crate::BackupError::Invalid(format!("exclude pattern {raw:?}: {why}"))
            })?);
        }
        Ok(Self { patterns: parsed })
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Decide one entry: `rel` is its POSIX path relative to the
    /// source root (no leading `/`, never empty), `is_dir` says
    /// whether the entry itself is a directory (a symlink to one
    /// is not). Returns the index of the deciding pattern and
    /// whether it excludes, or `None` when no pattern matches the
    /// entry or any ancestor directory of it.
    pub fn decision(&self, rel: &str, is_dir: bool) -> Option<(usize, bool)> {
        if rel.is_empty() {
            return None;
        }
        let segments: Vec<&str> = rel.split('/').collect();
        let mut decided = None;
        for (index, pattern) in self.patterns.iter().enumerate() {
            if pattern.matches_entry(&segments, is_dir) {
                decided = Some((index, !pattern.negated));
            }
        }
        decided
    }

    pub fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
        matches!(self.decision(rel, is_dir), Some((_, true)))
    }

    /// Number of patterns in author order.
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Original text of pattern `index`, if it exists.
    pub fn pattern_text(&self, index: usize) -> Option<&str> {
        self.patterns.get(index).map(|p| p.raw.as_str())
    }

    /// One-line explanation of the decision for one entry,
    /// naming the deciding pattern by index and exact text
    /// (the question every "why was this file skipped?" asks).
    /// Bounded: pattern text is already length-capped at parse.
    pub fn explain(&self, rel: &str, is_dir: bool) -> String {
        match self.decision(rel, is_dir) {
            Some((index, true)) => format!(
                "{rel:?} is excluded by pattern {} {:?}",
                index + 1,
                self.patterns[index].raw
            ),
            Some((index, false)) => format!(
                "{rel:?} is re-included by pattern {} {:?}",
                index + 1,
                self.patterns[index].raw
            ),
            None => format!("{rel:?} matches no exclude pattern and is backed up"),
        }
    }

    /// Every pattern that matches this entry, in author order,
    /// with the last one marked as deciding. `explain` names
    /// only the winner; the trace is what an author needs when
    /// the winner is not the pattern they expected — it shows
    /// each earlier match the winner overrode, and whether a
    /// match was on the entry itself or on an ancestor
    /// directory (the usual surprise: `build/` deciding a file
    /// deep under `build`).
    pub fn trace(&self, rel: &str, is_dir: bool) -> Vec<ExcludeTraceStep> {
        let segments: Vec<&str> = rel.split('/').collect();
        let mut steps: Vec<ExcludeTraceStep> = Vec::new();
        for (index, pattern) in self.patterns.iter().enumerate() {
            if let Some(via) = pattern.matches_entry_detail(&segments, is_dir) {
                steps.push(ExcludeTraceStep {
                    index,
                    pattern: pattern.raw.clone(),
                    excluded: !pattern.negated,
                    via_ancestor: via.map(|end| segments[..end].join("/")),
                    deciding: false,
                });
            }
        }
        if let Some(last) = steps.last_mut() {
            last.deciding = true;
        }
        steps
    }

    /// Check a batch of `--exclude-path` specs against this
    /// set and render the report the CLI prints: diagnostics
    /// first, then one verdict line per path with its full
    /// trace. Specs are relative POSIX paths; a trailing `/`
    /// marks a directory. Anything that cannot be a path
    /// relative to a source root (absolute, `.`/`..` or empty
    /// segments, backslashes, control characters) is refused
    /// by name rather than silently matching nothing — the
    /// same fail-closed rule pattern parsing follows.
    pub fn check_paths(&self, specs: &[String]) -> Result<ExcludeCheckReport> {
        if specs.len() > MAX_EXCLUDE_CHECK_PATHS {
            return Err(crate::BackupError::Invalid(format!(
                "more than {MAX_EXCLUDE_CHECK_PATHS} --exclude-path values"
            )));
        }
        let mut checks = Vec::with_capacity(specs.len());
        for spec in specs {
            let (rel, is_dir) = parse_check_path(spec)?;
            checks.push(ExcludeCheck {
                excluded: self.is_excluded(&rel, is_dir),
                trace: self.trace(&rel, is_dir),
                path: rel,
                is_dir,
            });
        }
        Ok(ExcludeCheckReport {
            diagnostics: self.diagnose(),
            checks,
        })
    }

    /// Static lint over the pattern list: findings that are
    /// provably true from the list alone (never guesses about
    /// the source tree). A finding is advice, not an error —
    /// every pattern here parsed and still evaluates exactly
    /// as documented; the lint names patterns that can never
    /// decide anything, or that decide far more than their
    /// author likely meant.
    pub fn diagnose(&self) -> Vec<ExcludeDiagnostic> {
        let mut out = Vec::new();
        for (index, pattern) in self.patterns.iter().enumerate() {
            // A later pattern with the identical matcher always
            // overrides this one (last match wins), so this
            // pattern can never be the deciding one.
            if let Some(later) = self.patterns[index + 1..]
                .iter()
                .position(|p| p.same_matcher(pattern))
            {
                let later = index + 1 + later;
                let duplicate = self.patterns[later].raw == pattern.raw;
                out.push(ExcludeDiagnostic {
                    index,
                    kind: if duplicate {
                        ExcludeDiagnosticKind::Duplicate
                    } else {
                        ExcludeDiagnosticKind::ShadowedByLater
                    },
                    message: format!(
                        "pattern {} {:?} can never decide: pattern {} {:?} matches exactly the same entries and comes later",
                        index + 1,
                        pattern.raw,
                        later + 1,
                        self.patterns[later].raw
                    ),
                });
            }
            // A re-include with no earlier exclusion anywhere
            // re-includes nothing: entries are backed up by
            // default, so the negation is dead weight (usually
            // a sign the exclusion it was meant to carve out of
            // was deleted or moved below it).
            if pattern.negated && !self.patterns[..index].iter().any(|p| !p.negated) {
                out.push(ExcludeDiagnostic {
                    index,
                    kind: ExcludeDiagnosticKind::NegationWithoutPriorExclude,
                    message: format!(
                        "pattern {} {:?} re-includes, but no earlier pattern excludes anything",
                        index + 1,
                        pattern.raw
                    ),
                });
            }
            // `**`, `*` (basename) and `/*` (anchored) match
            // every entry — directly or via an ancestor — so
            // only later negations survive them. A dir-only
            // form (`**/`, `*/`) does not: a top-level file
            // has no ancestor directory to match and is not
            // itself a directory, so it is backed up.
            let star_only = pattern.segments.len() == 1
                && matches!(&pattern.segments[0], Segment::Glob(tokens)
                    if !tokens.is_empty()
                        && tokens.iter().all(|t| matches!(t, Token::Star)));
            if !pattern.negated
                && !pattern.dir_only
                && (star_only
                    || pattern
                        .segments
                        .iter()
                        .all(|s| matches!(s, Segment::DoubleStar)))
            {
                out.push(ExcludeDiagnostic {
                    index,
                    kind: ExcludeDiagnosticKind::MatchesEverything,
                    message: format!(
                        "pattern {} {:?} matches every entry; only later re-includes are backed up",
                        index + 1,
                        pattern.raw
                    ),
                });
            }
            if pattern
                .segments
                .windows(2)
                .any(|w| w.iter().all(|s| matches!(s, Segment::DoubleStar)))
            {
                out.push(ExcludeDiagnostic {
                    index,
                    kind: ExcludeDiagnosticKind::RedundantDoubleStar,
                    message: format!(
                        "pattern {} {:?} repeats `**/**`, which matches the same paths as one `**`",
                        index + 1,
                        pattern.raw
                    ),
                });
            }
        }
        out
    }

    /// Could a negation after pattern `after` re-include the
    /// directory `rel` or anything under it? The scan prunes an
    /// excluded directory only when this is false, so a negation
    /// is never defeated by pruning. Conservative: a basename or
    /// unanchored negation can match at any depth under `rel`, so
    /// it always counts; an anchored negation counts only when
    /// its segments are compatible with `rel` or a path under it.
    pub fn may_reinclude_under(&self, after: usize, rel: &str) -> bool {
        let dir_segments: Vec<&str> = rel.split('/').collect();
        let Some(rest) = after
            .checked_add(1)
            .and_then(|start| self.patterns.get(start..))
        else {
            return false;
        };
        rest.iter()
            .filter(|p| p.negated)
            .any(|p| p.could_match_at_or_under(&dir_segments))
    }
}

/// One [`ExcludeSet::diagnose`] finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludeDiagnostic {
    /// Zero-based index of the pattern the finding is about.
    pub index: usize,
    pub kind: ExcludeDiagnosticKind,
    /// Human-readable explanation naming the patterns involved.
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExcludeDiagnosticKind {
    /// The identical pattern text appears again later.
    Duplicate,
    /// A later pattern with the same matcher (different text)
    /// always overrides this one.
    ShadowedByLater,
    /// A `!` re-include with no earlier exclusion to carve out of.
    NegationWithoutPriorExclude,
    /// A non-negated `**`-only pattern excludes everything.
    MatchesEverything,
    /// Consecutive `**/**` segments are one `**`.
    RedundantDoubleStar,
}

/// Most paths one [`ExcludeSet::check_paths`] report covers.
pub const MAX_EXCLUDE_CHECK_PATHS: usize = 1_024;
/// Longest `--exclude-path` spec accepted.
pub const MAX_EXCLUDE_CHECK_PATH_LEN: usize = 4_096;

/// One matching pattern in an [`ExcludeSet::trace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludeTraceStep {
    /// Zero-based index in author order.
    pub index: usize,
    /// Original pattern text.
    pub pattern: String,
    /// True when this pattern excludes, false when it
    /// re-includes (`!pattern`).
    pub excluded: bool,
    /// The ancestor directory the pattern matched, when it
    /// matched an ancestor rather than the entry itself.
    pub via_ancestor: Option<String>,
    /// True for the last matching pattern — the one whose
    /// verdict stands.
    pub deciding: bool,
}

impl ExcludeTraceStep {
    pub fn line(&self) -> String {
        let verdict = if self.excluded {
            "excludes"
        } else {
            "re-includes"
        };
        let via = match &self.via_ancestor {
            Some(ancestor) => format!(" via ancestor directory {ancestor:?}"),
            None => String::new(),
        };
        let deciding = if self.deciding { " (deciding)" } else { "" };
        format!(
            "pattern {} {:?} {verdict}{via}{deciding}",
            self.index + 1,
            self.pattern
        )
    }
}

/// One checked path in an [`ExcludeCheckReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludeCheck {
    pub path: String,
    pub is_dir: bool,
    pub excluded: bool,
    pub trace: Vec<ExcludeTraceStep>,
}

/// Result of [`ExcludeSet::check_paths`]: pattern diagnostics
/// plus a verdict and trace per checked path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludeCheckReport {
    pub diagnostics: Vec<ExcludeDiagnostic>,
    pub checks: Vec<ExcludeCheck>,
}

impl ExcludeCheckReport {
    pub fn excluded_count(&self) -> usize {
        self.checks.iter().filter(|c| c.excluded).count()
    }

    /// True when the check found nothing to act on: no
    /// diagnostics and no excluded path. The CLI exits 1
    /// otherwise, so a script can gate on a clean pattern
    /// list that keeps the paths it must keep.
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty() && self.excluded_count() == 0
    }

    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for diagnostic in &self.diagnostics {
            out.push(format!("warning: {}", diagnostic.message));
        }
        for check in &self.checks {
            let kind = if check.is_dir { "directory" } else { "file" };
            out.push(format!(
                "{:?} ({kind}): {}",
                check.path,
                if check.excluded {
                    "excluded"
                } else {
                    "backed up"
                }
            ));
            if check.trace.is_empty() {
                out.push("  no pattern matches".to_string());
            }
            for step in &check.trace {
                out.push(format!("  {}", step.line()));
            }
        }
        out.push(format!(
            "{} path(s) checked, {} excluded, {} warning(s)",
            self.checks.len(),
            self.excluded_count(),
            self.diagnostics.len()
        ));
        out
    }
}

/// Parse one `--exclude-path` spec: a relative POSIX path,
/// trailing `/` for a directory. Refuses anything that
/// cannot name an entry under a source root.
pub fn parse_check_path(spec: &str) -> Result<(String, bool)> {
    let invalid =
        |why: &str| crate::BackupError::Invalid(format!("--exclude-path {spec:?}: {why}"));
    if spec.len() > MAX_EXCLUDE_CHECK_PATH_LEN {
        return Err(invalid("path is too long"));
    }
    if spec.chars().any(|c| c.is_control()) || crate::has_invisible_format(spec) {
        return Err(invalid("path contains a control character"));
    }
    if spec.contains('\\') {
        return Err(invalid(
            "use POSIX separators (`/`), as patterns are matched",
        ));
    }
    let (rel, is_dir) = match spec.strip_suffix('/') {
        Some(rest) => (rest, true),
        None => (spec, false),
    };
    if rel.is_empty() {
        return Err(invalid("path names nothing"));
    }
    if rel.starts_with('/') {
        return Err(invalid(
            "path must be relative to the source root, without a leading `/`",
        ));
    }
    for segment in rel.split('/') {
        if segment.is_empty() {
            return Err(invalid("path contains an empty segment (`//`)"));
        }
        if segment == "." || segment == ".." {
            return Err(invalid(
                "`.`/`..` segments are not allowed; paths are relative to the source root",
            ));
        }
    }
    Ok((rel.to_string(), is_dir))
}

impl ExcludePattern {
    /// Same matcher (negation, dir-only, anchoring, segments),
    /// whatever the author text was.
    fn same_matcher(&self, other: &Self) -> bool {
        self.negated == other.negated
            && self.dir_only == other.dir_only
            && self.anchored == other.anchored
            && self.basename == other.basename
            && self.segments == other.segments
    }

    fn parse(raw: &str) -> std::result::Result<Self, String> {
        if raw.is_empty() {
            return Err("pattern is empty".into());
        }
        if raw.len() > MAX_EXCLUDE_PATTERN_LEN {
            return Err(format!(
                "pattern is longer than {MAX_EXCLUDE_PATTERN_LEN} bytes"
            ));
        }
        if raw.chars().any(|c| c.is_control()) || crate::has_invisible_format(raw) {
            return Err("pattern contains a control character".into());
        }
        let (negated, body) = if let Some(rest) = raw.strip_prefix("\\!") {
            // `\!name`: a literal leading bang, not a negation.
            (false, format!("!{rest}"))
        } else if let Some(rest) = raw.strip_prefix('!') {
            (true, rest.to_string())
        } else {
            (false, raw.to_string())
        };
        let (dir_only, body) = match body.strip_suffix('/') {
            Some(rest) => (true, rest.to_string()),
            None => (false, body),
        };
        let (anchored, body) = match body.strip_prefix('/') {
            Some(rest) => (true, rest.to_string()),
            None => (false, body),
        };
        if body.is_empty() {
            return Err("pattern names nothing".into());
        }
        let basename = !anchored && !body.contains('/');
        let raw_segments: Vec<&str> = body.split('/').collect();
        if raw_segments.len() > MAX_EXCLUDE_SEGMENTS {
            return Err(format!(
                "pattern has more than {MAX_EXCLUDE_SEGMENTS} segments"
            ));
        }
        let mut segments = Vec::with_capacity(raw_segments.len());
        for segment in raw_segments {
            if segment.is_empty() {
                return Err("pattern contains an empty segment (`//`)".into());
            }
            if segment == "." || segment == ".." {
                return Err(format!(
                    "segment {segment:?} is not allowed; patterns are relative to the source root"
                ));
            }
            if segment == "**" {
                segments.push(Segment::DoubleStar);
            } else if segment.contains("**") {
                return Err("`**` must be a whole segment".into());
            } else {
                segments.push(Segment::Glob(parse_segment(segment)?));
            }
        }
        Ok(Self {
            raw: raw.to_string(),
            negated,
            dir_only,
            anchored,
            basename,
            segments,
        })
    }

    /// Match an entry or any ancestor directory of it. Ancestors
    /// are directories by construction, so a dir-only pattern can
    /// match an ancestor of a file (that is what prunes the
    /// subtree) but not the file itself.
    fn matches_entry(&self, segments: &[&str], is_dir: bool) -> bool {
        self.matches_entry_detail(segments, is_dir).is_some()
    }

    /// Like [`Self::matches_entry`], but says how it matched:
    /// `Some(Some(end))` when the ancestor directory
    /// `segments[..end]` matched, `Some(None)` when the entry
    /// itself matched, `None` when neither did. The shallowest
    /// matching ancestor is named: it is the directory whose
    /// pruning (or re-inclusion) governs the entry.
    fn matches_entry_detail(&self, segments: &[&str], is_dir: bool) -> Option<Option<usize>> {
        // Ancestor prefixes first, then the entry itself.
        for end in 1..segments.len() {
            if self.matches_path(&segments[..end]) {
                return Some(Some(end));
            }
        }
        if (!self.dir_only || is_dir) && self.matches_path(segments) {
            return Some(None);
        }
        None
    }

    /// Match one concrete relative path (a directory prefix or the
    /// entry itself) against the pattern body, ignoring the
    /// dir-only flag (the caller applies it).
    fn matches_path(&self, path: &[&str]) -> bool {
        if self.basename {
            // One segment by construction; `**` alone matches
            // every name.
            return match &self.segments[0] {
                Segment::DoubleStar => true,
                Segment::Glob(tokens) => segment_matches(tokens, path[path.len() - 1]),
            };
        }
        if self.anchored {
            return segments_match(&self.segments, path);
        }
        // Unanchored path pattern: may start at any depth.
        (0..path.len()).any(|start| segments_match(&self.segments, &path[start..]))
    }

    fn could_match_at_or_under(&self, dir: &[&str]) -> bool {
        if self.basename || !self.anchored {
            // Can match a name / path at any depth under `dir`.
            return true;
        }
        anchored_could_match(&self.segments, dir)
    }
}

/// Can anchored pattern segments match `dir` itself, an ancestor
/// of it, or some path under it? Segment globs are tested against
/// the concrete directory names they would have to align with;
/// once the pattern runs past the directory, its remaining
/// segments can always name something underneath.
fn anchored_could_match(pattern: &[Segment], dir: &[&str]) -> bool {
    // DP over (pattern index, dir index), filled back to
    // front: the naive recursion is exponential in stacked
    // `**` segments (a 28-`**` anchored negation against a
    // 28-deep directory never finishes), and recursion depth
    // grew with directory depth. f(p, d) = pattern[p..] could
    // match at/under dir[d..]; empty pattern or dir means the
    // remaining pattern can name something at/under here.
    let mut f = vec![vec![true; dir.len() + 1]; pattern.len() + 1];
    for pi in (0..pattern.len()).rev() {
        for di in (0..dir.len()).rev() {
            f[pi][di] = match &pattern[pi] {
                Segment::DoubleStar => f[pi + 1][di] || f[pi][di + 1],
                Segment::Glob(tokens) => segment_matches(tokens, dir[di]) && f[pi + 1][di + 1],
            };
        }
    }
    f[0][0]
}

/// Whole-path segment matching with `**`.
fn segments_match(pattern: &[Segment], path: &[&str]) -> bool {
    // DP over (pattern index, path index), filled back to
    // front, so stacked `**` segments stay polynomial and
    // neither pattern nor path depth becomes recursion depth.
    // f(p, s) = pattern[p..] matches path[s..] exactly.
    let mut f = vec![vec![false; path.len() + 1]; pattern.len() + 1];
    f[pattern.len()][path.len()] = true;
    for pi in (0..=pattern.len()).rev() {
        for si in (0..=path.len()).rev() {
            if pi == pattern.len() {
                continue; // only si == path.len() is true, set above
            }
            f[pi][si] = match &pattern[pi] {
                Segment::DoubleStar => f[pi + 1][si] || (si < path.len() && f[pi][si + 1]),
                Segment::Glob(tokens) => {
                    si < path.len() && segment_matches(tokens, path[si]) && f[pi + 1][si + 1]
                }
            };
        }
    }
    f[0][0]
}

/// Tokenize one segment. `[` must open a well-formed class;
/// everything else except `*`/`?` is literal (backslash included).
fn parse_segment(segment: &str) -> std::result::Result<Vec<Token>, String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            '?' => {
                tokens.push(Token::AnyChar);
                i += 1;
            }
            '[' => {
                let (token, next) = parse_class(&chars, i)?;
                tokens.push(token);
                i = next;
            }
            c => {
                tokens.push(Token::Literal(c));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

/// Parse `[...]` starting at `start` (the `[`). A `]` right after
/// `[` or `[!` is a literal member; `-` at either end is literal;
/// `a-z` is a range and a reversed range is an error.
fn parse_class(chars: &[char], start: usize) -> std::result::Result<(Token, usize), String> {
    let mut i = start + 1;
    let negated = if i < chars.len() && chars[i] == '!' {
        i += 1;
        true
    } else {
        false
    };
    let mut ranges: Vec<(char, char)> = Vec::new();
    // A leading `]` is a member, not the closer.
    if i < chars.len() && chars[i] == ']' {
        ranges.push((']', ']'));
        i += 1;
    }
    loop {
        if i >= chars.len() {
            return Err("unterminated character class `[`".into());
        }
        if chars[i] == ']' {
            if ranges.is_empty() {
                return Err("empty character class `[]`".into());
            }
            // Normalize a one-character class (`[b]`, `[b-b]`)
            // to the literal it is, so matcher equality (and
            // therefore shadow diagnostics) sees through it.
            if !negated && ranges.len() == 1 && ranges[0].0 == ranges[0].1 {
                return Ok((Token::Literal(ranges[0].0), i + 1));
            }
            return Ok((Token::Class { negated, ranges }, i + 1));
        }
        let lo = chars[i];
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let hi = chars[i + 2];
            if lo > hi {
                return Err(format!("reversed character range `{lo}-{hi}`"));
            }
            ranges.push((lo, hi));
            i += 3;
        } else {
            ranges.push((lo, lo));
            i += 1;
        }
    }
}

/// Classic wildcard DP over tokens x text chars, so a segment
/// full of `*` cannot blow up exponentially on a long name.
fn segment_matches(tokens: &[Token], text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    // dp[t] = tokens[..t] match the text consumed so far.
    let mut dp = vec![false; tokens.len() + 1];
    dp[0] = true;
    for (t, token) in tokens.iter().enumerate() {
        if matches!(token, Token::Star) {
            dp[t + 1] = dp[t];
        }
    }
    for ch in &text {
        let mut next = vec![false; tokens.len() + 1];
        for (t, token) in tokens.iter().enumerate() {
            next[t + 1] = match token {
                Token::Star => next[t] || dp[t + 1],
                Token::AnyChar => dp[t],
                Token::Literal(c) => dp[t] && c == ch,
                Token::Class { negated, ranges } => {
                    dp[t] && (ranges.iter().any(|(lo, hi)| lo <= ch && ch <= hi) != *negated)
                }
            };
        }
        dp = next;
    }
    dp[tokens.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(patterns: &[&str]) -> ExcludeSet {
        ExcludeSet::parse_all(&patterns.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn glob_match_corpus() {
        // A trailing slash on a fixture path marks a directory entry.
        let corpus = [
            ("src/*.rs", "src/main.rs", true),
            ("src/*.rs", "tmp/src/lib.rs", true),
            ("src/*.rs", "src/sub/main.rs", false),
            ("src/*.rs", "source/main.rs", false),
            ("src/**/mod.rs", "src/mod.rs", true),
            ("src/**/mod.rs", "src/a/b/mod.rs", true),
            ("src/**/mod.rs", "w/src/a/mod.rs", true),
            ("src/**/mod.rs", "src/a/module.rs", false),
            ("/src/**/mod.rs", "src/mod.rs", true),
            ("/src/**/mod.rs", "src/a/b/mod.rs", true),
            ("/src/**/mod.rs", "w/src/a/mod.rs", false),
            ("/src/**/mod.rs", "src/a/module.rs", false),
            ("file?.txt", "file1.txt", true),
            ("file?.txt", "file🦀.txt", true),
            ("file?.txt", "file.txt", false),
            ("file?.txt", "fileab.txt", false),
            ("v[0-9][0-9]", "v00", true),
            ("v[0-9][0-9]", "releases/v99/index", true),
            ("v[0-9][0-9]", "v9", false),
            ("v[0-9][0-9]", "v１２", false),
            ("file[!0-9].txt", "fileé.txt", true),
            ("file[!0-9].txt", "file-.txt", true),
            ("file[!0-9].txt", "file7.txt", false),
            ("file[!0-9].txt", "fileéé.txt", false),
            ("build/", "build/", true),
            ("build/", "build", false),
            ("build/", "src/build/a.o", true),
            ("build/", "src/builds/a.o", false),
            ("/build/", "build/", true),
            ("/build/", "build/a.o", true),
            ("/build/", "src/build/", false),
            ("/build/", "build", false),
            ("*.tmp", ".tmp", true),
            ("*.tmp", ".cache/file.tmp", true),
            ("*.tmp", "sub/.scratch.tmp/index", true),
            ("*.tmp", ".tmpfile", false),
            (".cache/*", "x/.cache/.key", true),
            (".cache/*", ".cache/junk/data", true),
            (".cache/*", "cache/.key", false),
            (".cache/*", ".cache/", false),
            ("/café/?.txt", "café/中.txt", true),
            ("/café/?.txt", "café/é.txt", true),
            ("/café/?.txt", "café/e\u{301}.txt", false),
            ("/café/?.txt", "cafe\u{301}/中.txt", false),
            ("nothing-to-back-up", "anything", false),
            ("nothing-to-back-up", "nested/anything", false),
            ("nothing-to-back-up", "Nothing-to-back-up/", false),
            ("nothing-to-back-up", "nothing-to-back-up.bak", false),
        ];
        for (pattern, fixture, expected) in corpus {
            let directory = fixture.strip_suffix('/');
            assert_eq!(
                set(&[pattern]).is_excluded(directory.unwrap_or(fixture), directory.is_some()),
                expected,
                "{pattern:?} against {fixture:?}"
            );
        }
    }

    #[test]
    fn glob_malformed_and_literal_backslash() {
        for (pattern, reason) in [
            ("", "pattern is empty"),
            ("[", "unterminated character class"),
            ("file[!0-9", "unterminated character class"),
            ("file[!0-9!.txt", "unterminated character class"),
            ("[z-a]", "reversed character range"),
            ("name**", "`**` must be a whole segment"),
        ] {
            let err = ExcludeSet::parse_all(&[pattern.to_owned()]).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains(&format!("exclude pattern {pattern:?}: {reason}")),
                "unexpected error for {pattern:?}: {err}"
            );
        }

        // A trailing backslash is a literal in the glob dialect.
        let excludes = set(&[r"file\"]);
        assert!(excludes.is_excluded(r"nested/file\", false));
        assert!(!excludes.is_excluded("nested/file", false));
        assert!(!excludes.is_excluded("file/child", false));
    }

    enum ModelAtom {
        Literal(char),
        Any,
        Star,
        Class {
            members: &'static str,
            negated: bool,
        },
    }

    // Enumerate every possible split at a star. The generator keeps segments
    // short enough for this deliberately unoptimized reference matcher.
    fn model_match_name(atoms: &[ModelAtom], name: &[char]) -> bool {
        use ModelAtom::*;
        match atoms.split_first() {
            None => name.is_empty(),
            Some((Star, rest)) => (0..=name.len()).any(|n| model_match_name(rest, &name[n..])),
            Some((atom, rest)) => name.split_first().is_some_and(|(&ch, suffix)| {
                let matches = match atom {
                    Literal(expected) => ch == *expected,
                    Any => true,
                    Class { members, negated } => members.contains(ch) != *negated,
                    Star => unreachable!(),
                };
                matches && model_match_name(rest, suffix)
            }),
        }
    }

    // None represents a segment-wide wildcard (**).
    fn model_match_path(pattern: &[Option<&[ModelAtom]>], path: &[&str]) -> bool {
        match pattern.split_first() {
            None => path.is_empty(),
            Some((None, rest)) => (0..=path.len()).any(|n| model_match_path(rest, &path[n..])),
            Some((Some(atoms), rest)) => path.split_first().is_some_and(|(name, suffix)| {
                model_match_name(atoms, &name.chars().collect::<Vec<_>>())
                    && model_match_path(rest, suffix)
            }),
        }
    }

    #[test]
    fn glob_matches_naive_model_on_seeded_paths() {
        use ModelAtom::*;

        // Pair raw globs with handwritten model atoms and example matches.
        // The reference matcher never calls the production glob parser.
        let segments: [(&str, Option<&[ModelAtom]>, &str); 8] = [
            ("**", None, ""),
            ("a", Some(&[Literal('a')]), "a"),
            (".é", Some(&[Literal('.'), Literal('é')]), ".é"),
            ("*", Some(&[Star]), ".foo"),
            ("*a*", Some(&[Star, Literal('a'), Star]), "baaa"),
            ("?中", Some(&[Any, Literal('中')]), "🦀中"),
            (
                "[a-c]?",
                Some(&[
                    Class {
                        members: "abc",
                        negated: false,
                    },
                    Any,
                ]),
                "cé",
            ),
            (
                "[!0-9]",
                Some(&[Class {
                    members: "0123456789",
                    negated: true,
                }]),
                "中",
            ),
        ];
        let names = ["a", "b", "1", ".é", "aaa", "🦀中", "cé", "中", "nested"];

        for seed in [917_u32, 0x4a9d_26b3, 0x8e03_175f] {
            let mut state = seed;
            let mut choose = |limit: usize| {
                // xorshift32 with nonzero seeds and no external state.
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as usize % limit
            };
            let mut matches = 0;
            for case in 0..512 {
                let anchored = choose(2) == 0;
                let dir_only = choose(2) == 0;
                let is_dir = choose(2) == 0;
                let mut raw = Vec::new();
                let mut model = Vec::new();
                let mut path = Vec::new();
                if !anchored {
                    model.push(None);
                }
                if choose(4) == 0 {
                    path.push(names[choose(names.len())]);
                }
                for _ in 0..1 + choose(4) {
                    let (glob, atoms, witness) = segments[choose(segments.len())];
                    raw.push(glob);
                    model.push(atoms);
                    if atoms.is_none() {
                        for _ in 0..choose(3) {
                            path.push(names[choose(names.len())]);
                        }
                    } else if choose(4) == 0 {
                        path.push(names[choose(names.len())]);
                    } else {
                        path.push(witness);
                    }
                }
                if path.is_empty() || choose(4) == 0 {
                    path.push(names[choose(names.len())]);
                }

                let leading = if anchored { "/" } else { "" };
                let trailing = if dir_only { "/" } else { "" };
                let pattern = format!("{leading}{}{trailing}", raw.join("/"));
                // Any matching ancestor excludes the entry. Only the
                // entry itself needs a kind check for directory-only globs.
                let eligible_depth = path.len() - usize::from(dir_only && !is_dir);
                let expected =
                    (1..=eligible_depth).any(|end| model_match_path(&model, &path[..end]));
                matches += usize::from(expected);
                let relative = path.join("/");
                assert_eq!(
                    set(&[&pattern]).is_excluded(&relative, is_dir),
                    expected,
                    "seed {seed:#010x}, case {case}: {pattern:?} against {relative:?} (directory: {is_dir})"
                );
            }
            assert!(
                (64..=448).contains(&matches),
                "seed {seed:#010x}: {matches} matches out of 512"
            );
        }
    }

    #[test]
    fn basename_patterns_keep_their_historical_meaning() {
        let s = set(&["*.tmp", ".DS_Store", "target"]);
        assert!(s.is_excluded("a.tmp", false));
        assert!(s.is_excluded("sub/dir/a.tmp", false));
        assert!(s.is_excluded(".DS_Store", false));
        assert!(s.is_excluded("x/.DS_Store", false));
        assert!(!s.is_excluded("a.tmpx", false));
        assert!(!s.is_excluded("tmp", false));
        // The fix: a directory named `target` is excluded, and so
        // is everything under it, at any depth.
        assert!(s.is_excluded("target", true));
        assert!(s.is_excluded("crates/x/target/debug/app", false));
        assert!(!s.is_excluded("target2", true));
        // A `*.tmp` directory prunes its contents too.
        assert!(s.is_excluded("scratch.tmp/notes.txt", false));
    }

    #[test]
    fn segment_globs_star_question_and_classes() {
        let s = set(&["build-?.log", "[abc]*.o", "file[!0-9].txt", "v[0-9][0-9]"]);
        assert!(s.is_excluded("build-1.log", false));
        assert!(!s.is_excluded("build-12.log", false));
        assert!(s.is_excluded("apple.o", false));
        assert!(!s.is_excluded("date.o", false));
        assert!(s.is_excluded("filex.txt", false));
        assert!(!s.is_excluded("file5.txt", false));
        assert!(s.is_excluded("deep/v42", true));
        assert!(!s.is_excluded("v4", true));
        // `*` matches the empty run and leading dots, as the old
        // suffix test did.
        assert!(set(&["*.tmp"]).is_excluded(".tmp", false));
        // Case-sensitive everywhere.
        assert!(!set(&["target"]).is_excluded("Target", true));
        // A literal leading bang via `\!`.
        let s = set(&["\\!important.txt"]);
        assert!(s.is_excluded("!important.txt", false));
        assert!(!s.is_excluded("important.txt", false));
    }

    #[test]
    fn path_patterns_anchor_and_float() {
        let floating = set(&["docs/*.md"]);
        assert!(floating.is_excluded("docs/a.md", false));
        assert!(floating.is_excluded("notes/docs/a.md", false));
        assert!(!floating.is_excluded("docs/sub/a.md", false));
        assert!(!floating.is_excluded("docs/a.txt", false));

        let anchored = set(&["/docs/*.md"]);
        assert!(anchored.is_excluded("docs/a.md", false));
        assert!(!anchored.is_excluded("notes/docs/a.md", false));

        let anchored_dir = set(&["/build"]);
        assert!(anchored_dir.is_excluded("build/out.bin", false));
        assert!(!anchored_dir.is_excluded("x/build/out.bin", false));
    }

    #[test]
    fn double_star_segments() {
        let s = set(&["**/cache", "build/**", "a/**/b.txt"]);
        assert!(s.is_excluded("cache", true));
        assert!(s.is_excluded("x/y/cache/data", false));
        assert!(s.is_excluded("build", true));
        assert!(s.is_excluded("build/x/y/z", false));
        assert!(s.is_excluded("a/b.txt", false));
        assert!(s.is_excluded("a/x/y/b.txt", false));
        assert!(!s.is_excluded("a/x/y/c.txt", false));
        assert!(!s.is_excluded("other/b.txt", false));
        // `**` alone excludes everything.
        assert!(set(&["**"]).is_excluded("anything/at/all", false));
    }

    #[test]
    fn dir_only_patterns_do_not_match_files_or_links() {
        let s = set(&["build/"]);
        assert!(s.is_excluded("build", true));
        assert!(s.is_excluded("build/out.bin", false));
        // A file (or a symlink, reported is_dir=false) named
        // `build` is not matched by `build/`.
        assert!(!s.is_excluded("build", false));
        assert!(!s.is_excluded("x/build", false));
    }

    #[test]
    fn last_matching_pattern_decides() {
        let s = set(&["*.log", "!keep.log"]);
        assert!(s.is_excluded("a.log", false));
        assert!(!s.is_excluded("keep.log", false));
        assert!(!s.is_excluded("sub/keep.log", false));

        let s = set(&["build/", "!build/keep.txt"]);
        assert!(s.is_excluded("build", true));
        assert!(s.is_excluded("build/junk.bin", false));
        assert!(!s.is_excluded("build/keep.txt", false));
        // Reverse order: the exclusion is last, so it wins.
        let s = set(&["!build/keep.txt", "build/"]);
        assert!(s.is_excluded("build/keep.txt", false));
        // Re-including the directory itself re-includes contents
        // (the negation matches the ancestor).
        let s = set(&["build/", "!build"]);
        assert!(!s.is_excluded("build/anything", false));
    }

    #[test]
    fn may_reinclude_under_gates_pruning() {
        // Anchored negation elsewhere: pruning is safe.
        let s = set(&["build/", "!/other/keep.txt"]);
        let (index, excluded) = s.decision("build", true).unwrap();
        assert!(excluded);
        assert!(!s.may_reinclude_under(index, "build"));
        // Anchored negation under the excluded directory: descend.
        let s = set(&["build/", "!/build/keep.txt"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(s.may_reinclude_under(index, "build"));
        // Basename / unanchored negations can match at any depth.
        let s = set(&["build/", "!keep.txt"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(s.may_reinclude_under(index, "build"));
        let s = set(&["build/", "!sub/keep.txt"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(s.may_reinclude_under(index, "build"));
        // A negation *before* the deciding exclusion cannot
        // re-include (last match wins), so pruning stays safe.
        let s = set(&["!keep.txt", "build/"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(!s.may_reinclude_under(index, "build"));
        // Glob segment in an anchored negation.
        let s = set(&["b*/", "!/build/keep.txt"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(s.may_reinclude_under(index, "build"));
        let s = set(&["build/", "!/b?ild/keep.txt"]);
        let (index, _) = s.decision("build", true).unwrap();
        assert!(s.may_reinclude_under(index, "build"));
    }

    #[test]
    fn malformed_patterns_are_rejected_by_name() {
        for bad in [
            "", "!", "/", "!/", "a//b", "./a", "a/../b", "a**", "***", "[abc", "[]", "[!]",
            "[z-a]", "a\tb",
        ] {
            let err = ExcludeSet::parse_all(&[bad.to_string()]).unwrap_err();
            assert!(
                err.to_string().contains("exclude pattern"),
                "{bad:?} -> {err}"
            );
        }
        // Well-formed edge cases parse.
        for good in [
            "[]a]",
            "[a-]",
            "[-a]",
            "**",
            "/**",
            "a/**",
            "\\!x",
            "sp ace.txt",
        ] {
            assert!(
                ExcludeSet::parse_all(&[good.to_string()]).is_ok(),
                "{good:?}"
            );
        }
        assert!(set(&["[]a]"]).is_excluded("]", false));
        assert!(set(&["[a-]"]).is_excluded("-", false));
    }

    #[test]
    fn hostile_exclude_inputs_do_not_panic_or_blow_up() {
        // Index past the pattern list (incl. overflow) is "no
        // later negation", not a panic.
        let s = set(&["build/", "!build/keep.txt"]);
        assert!(!s.may_reinclude_under(usize::MAX, "build"));
        assert!(!s.may_reinclude_under(99, "build"));
        // Empty rel path matches nothing, even `*`.
        assert_eq!(set(&["*"]).decision("", false), None);
        // Stacked `**` in an anchored negation: the could-match
        // check must be polynomial, not exponential in segments.
        let pat = format!("!/{}/zzz", vec!["**"; 28].join("/"));
        let s = set(&["x/", &pat]);
        let dir = vec!["a"; 28].join("/");
        assert!(s.may_reinclude_under(0, &dir));
        let deep = vec!["a"; 200].join("/");
        assert!(!set(&["/**/zzz"]).is_excluded(&deep, true));
    }

    #[test]
    fn explain_names_the_deciding_pattern() {
        let s = set(&["*.log", "!keep.log"]);
        assert!(s.explain("a.log", false).contains("excluded by pattern 1"));
        assert!(s
            .explain("keep.log", false)
            .contains("re-included by pattern 2"));
        assert!(s
            .explain("a.txt", false)
            .contains("matches no exclude pattern"));
        assert_eq!(s.len(), 2);
        assert_eq!(s.pattern_text(1), Some("!keep.log"));
        assert_eq!(s.pattern_text(2), None);
        // Out-of-range pruning probe is a safe "no", not a panic.
        assert!(!s.may_reinclude_under(usize::MAX, "build"));
        assert!(!s.may_reinclude_under(99, "build"));
    }

    #[test]
    fn diagnose_flags_only_provable_findings() {
        let s = set(&["*.tmp", "target", "*.tmp", "!keep.txt"]);
        let d = s.diagnose();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].index, 0);
        assert_eq!(d[0].kind, ExcludeDiagnosticKind::Duplicate);

        // Same matcher, different text: `cache` (basename) and
        // `**/cache` differ structurally, but `/a/**/**` vs
        // itself with redundant stars is caught two ways.
        let s = set(&["!orphan.txt", "**", "a/**/**/b"]);
        let kinds: Vec<_> = s.diagnose().iter().map(|d| (d.index, d.kind)).collect();
        assert!(kinds.contains(&(0, ExcludeDiagnosticKind::NegationWithoutPriorExclude)));
        assert!(kinds.contains(&(1, ExcludeDiagnosticKind::MatchesEverything)));
        assert!(kinds.contains(&(2, ExcludeDiagnosticKind::RedundantDoubleStar)));

        // A healthy list is silent, including a negation that
        // follows a real exclusion and a `**` re-include.
        let s = set(&["build/", "!build/keep.txt", "*.log", "!**/keep.log"]);
        assert!(s.diagnose().is_empty(), "{:?}", s.diagnose());
        // Same matcher through a one-character class.
        let s = set(&["[b]uild", "build"]);
        let d = s.diagnose();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].kind, ExcludeDiagnosticKind::ShadowedByLater);
        // Negated everything is not MatchesEverything.
        assert!(set(&["*.tmp", "!**"]).diagnose().is_empty());
    }

    #[test]
    fn trace_shows_every_match_and_the_deciding_one() {
        let s = set(&["build/", "!build/keep.txt", "*.txt"]);
        let trace = s.trace("build/keep.txt", false);
        assert_eq!(trace.len(), 3, "{trace:?}");
        // `build/` matched the ancestor directory, not the file.
        assert_eq!(trace[0].via_ancestor.as_deref(), Some("build"));
        assert!(trace[0].excluded && !trace[0].deciding);
        assert_eq!(trace[1].via_ancestor, None);
        assert!(!trace[1].excluded && !trace[1].deciding);
        // The later `*.txt` re-excludes: last match decides.
        assert!(trace[2].excluded && trace[2].deciding);
        assert!(trace[2].line().contains("(deciding)"));
        assert!(s.is_excluded("build/keep.txt", false));
        // No match is an empty trace, and a directory matching
        // a dir-only pattern matches itself, not an ancestor.
        assert!(s.trace("notes.md", false).is_empty());
        let trace = s.trace("build", true);
        assert_eq!(trace.len(), 1);
        assert_eq!(trace[0].via_ancestor, None);
    }

    #[test]
    fn check_paths_reports_verdicts_and_refuses_bad_specs() {
        let s = set(&["*.tmp", "build/", "!build/keep.txt"]);
        let report = s
            .check_paths(&[
                "a.tmp".to_string(),
                "build/keep.txt".to_string(),
                "build/".to_string(),
                "notes.md".to_string(),
            ])
            .unwrap();
        assert_eq!(report.excluded_count(), 2);
        assert!(!report.is_clean());
        let lines = report.lines().join("\n");
        assert!(lines.contains("\"a.tmp\" (file): excluded"), "{lines}");
        assert!(lines.contains("\"build\" (directory): excluded"), "{lines}");
        assert!(
            lines.contains("via ancestor directory \"build\""),
            "{lines}"
        );
        assert!(lines.contains("no pattern matches"), "{lines}");
        assert!(lines.contains("4 path(s) checked, 2 excluded"), "{lines}");
        // A clean list keeping clean paths is clean.
        let report = set(&["*.tmp"])
            .check_paths(&["notes.md".to_string()])
            .unwrap();
        assert!(report.is_clean());
        // Diagnostics alone make it unclean.
        let report = set(&["*.tmp", "*.tmp"])
            .check_paths(&["notes.md".to_string()])
            .unwrap();
        assert!(!report.is_clean());
        assert!(report.lines()[0].starts_with("warning:"));
        for bad in ["", "/", "/abs.txt", "a//b", "./a", "a/../b", "a\\b.txt"] {
            let err = s.check_paths(&[bad.to_string()]).unwrap_err();
            assert!(
                err.to_string().contains("--exclude-path"),
                "{bad:?} -> {err}"
            );
        }
        let many: Vec<String> = (0..=MAX_EXCLUDE_CHECK_PATHS)
            .map(|i| format!("f{i}.txt"))
            .collect();
        assert!(s.check_paths(&many).is_err());
    }

    #[test]
    fn diagnose_matches_everything_forms() {
        for pattern in ["**", "/**", "*", "/*"] {
            let d = set(&[pattern]).diagnose();
            assert_eq!(d.len(), 1, "{pattern}: {d:?}");
            assert_eq!(d[0].kind, ExcludeDiagnosticKind::MatchesEverything);
            assert!(set(&[pattern]).is_excluded("top.txt", false));
        }
        // Dir-only forms spare top-level files, so the
        // everything-warning would be a lie for them.
        for pattern in ["**/", "*/"] {
            assert!(set(&[pattern]).diagnose().is_empty(), "{pattern}");
            assert!(!set(&[pattern]).is_excluded("top.txt", false));
            assert!(set(&[pattern]).is_excluded("dir/top.txt", false));
        }
        // `a/*` is not everything either.
        assert!(set(&["a/*"]).diagnose().is_empty());
    }

    #[test]
    fn parse_all_caps_pattern_count() {
        let many: Vec<String> = (0..=MAX_EXCLUDE_PATTERNS)
            .map(|i| format!("f{i}.tmp"))
            .collect();
        assert!(ExcludeSet::parse_all(&many).is_err());
        assert!(ExcludeSet::parse_all(&many[..MAX_EXCLUDE_PATTERNS]).is_ok());
    }
}
