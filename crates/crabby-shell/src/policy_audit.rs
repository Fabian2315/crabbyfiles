//! Guarded audit log for `policy_gate` decisions.
//!
//! `settings_applet_consumers::policy_gate` answers whether a
//! policy allows something, but leaves no trace of who asked
//! or what was decided. This module is that trace: one strict
//! tab-separated line per decision in
//! `<settings dir>/applets/policy-audit.txt`, beside the applet
//! state files and guarded the same way (bounded regular-file
//! read, symlinked parent/target refusal, atomic 0600
//! rewrite).
//!
//! Line format:
//!
//! ```text
//! secs<TAB>actor<TAB>policy_id<TAB>verdict<TAB>value-or-dash
//! ```
//!
//! `verdict` is `allowed`, `denied`, or `unconfigured`; the
//! value field carries the `PolicyGate::Allowed` payload, or
//! `-` when there is none (always `-` for the other verdicts).
//! Fields are validated before anything is written: bounded
//! length, non-empty, no tab/newline/control characters, no
//! leading or trailing space, and a value of exactly `-` is
//! refused because it would be indistinguishable from "no
//! value". A field that fails validation is an error and
//! nothing is written — values are never sanitized into the
//! log, so the log never contains a rewritten version of what
//! was decided.
//!
//! The log is bounded: at most [`MAX_LINES`] lines and
//! [`MAX_BYTES`] bytes. Appending past either cap rotates by
//! dropping the oldest entries and keeping the newest half.
//! Parsing is strict, mirroring `family_usage`: a malformed
//! line, an oversize file, or more than [`MAX_LINES`] entries
//! is corrupt state, every entry point returns `Err`, and the
//! file is never overwritten — the evidence is preserved for
//! a human to inspect or remove. A missing file is an empty
//! log.
//!
//! Honest limits: the file is owner-only (0600) but not
//! tamper-proof against the account that owns it — that
//! account can edit, truncate, or delete it, and only a
//! privileged helper or an append-only store could prevent
//! that. Rotation deliberately discards old entries, so this
//! is a recent-decisions trace, not a permanent record.
//! Read-modify-write takes no lock, so concurrent recorders
//! can lose an entry. The session-services loop records
//! through [`record_decision`]; shell-next15 wired the read
//! side (Settings audit card, CLI, sensitive agent verb) and
//! confirmed pruning through `shell_surfaces`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{read_bounded_regular, write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{policy_gate, PolicyGate};

/// Hard cap on log lines. Appending past it rotates to the
/// newest half; a pre-existing file past it is corrupt.
pub const MAX_LINES: usize = 1000;

/// Hard cap on log size in bytes. Appending past it rotates;
/// a pre-existing file past it is corrupt.
pub const MAX_BYTES: usize = 256 * 1024;

const MAX_ACTOR_LEN: usize = 64;
const MAX_POLICY_ID_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 256;

pub fn audit_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("policy-audit.txt")
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// One audited verdict, mirroring [`PolicyGate`]'s shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    Allowed,
    Denied,
    Unconfigured,
}

impl AuditVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditVerdict::Allowed => "allowed",
            AuditVerdict::Denied => "denied",
            AuditVerdict::Unconfigured => "unconfigured",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "allowed" => Some(AuditVerdict::Allowed),
            "denied" => Some(AuditVerdict::Denied),
            "unconfigured" => Some(AuditVerdict::Unconfigured),
            _ => None,
        }
    }

    pub fn from_id(text: &str) -> Option<Self> {
        Self::parse(text)
    }
}

/// One parsed audit line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Epoch seconds supplied by the caller.
    pub secs: i64,
    /// Who asked (a component or agent name, caller-chosen).
    pub actor: String,
    pub policy_id: String,
    pub verdict: AuditVerdict,
    /// The `Allowed` payload, when the gate carried one.
    pub value: Option<String>,
}

/// Field rules shared by writing and strict parsing, so a
/// line this module writes always parses and a line it parses
/// could have been written: non-empty, at most `max` bytes,
/// no control characters (tab and newline included, which
/// keeps the line format safe), no leading/trailing space.
fn validate_field(name: &str, value: &str, max: usize) -> io::Result<()> {
    let ok = !value.is_empty()
        && value.len() <= max
        && value.chars().all(|c| {
            !c.is_control()
                && !(c.is_whitespace() && c != ' ')
                && !matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                    | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
        })
        && !value.starts_with(' ')
        && !value.ends_with(' ');
    if ok {
        Ok(())
    } else {
        Err(invalid_input(format!("invalid audit {name}: {value:?}")))
    }
}

fn validate_value(value: &str) -> io::Result<()> {
    validate_field("value", value, MAX_VALUE_LEN)?;
    if value == "-" {
        return Err(invalid_input(
            "invalid audit value: \"-\" is the no-value marker".into(),
        ));
    }
    Ok(())
}

/// Refuse when any existing component of `dir` is a symlink,
/// not a directory, or a `..`, mirroring `family_usage` so
/// reads cannot be redirected through a planted link either.
/// Missing components are fine.
fn refuse_symlinked_parent(dir: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        if comp == std::path::Component::ParentDir {
            return Err(io::Error::other(format!(
                "{} contains a parent-directory component; refusing",
                dir.display()
            )));
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(io::Error::other(format!(
                        "{} is a symlink; refusing",
                        cur.display()
                    )));
                }
                if !md.is_dir() {
                    return Err(io::Error::other(format!(
                        "{} is not a directory; refusing",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::other(format!(
                    "could not stat {}: {e}",
                    cur.display()
                )))
            }
        }
    }
    Ok(())
}

/// Load and strictly parse the log. A missing file is an
/// empty log; anything present but malformed, oversize,
/// non-regular, or behind a symlink is an error.
fn load_entries(roots: &BackendRoots) -> io::Result<Vec<AuditEntry>> {
    refuse_symlinked_parent(&roots.state_dir)?;
    let path = audit_file(roots);
    let Some(text) = read_bounded_regular(&path).map_err(io::Error::other)? else {
        return Ok(Vec::new());
    };
    let corrupt = |why: &str| {
        invalid_data(format!(
            "{} is corrupt ({why}); refusing to guess audit history",
            path.display()
        ))
    };
    if text.len() > MAX_BYTES {
        return Err(corrupt("log exceeds the byte cap"));
    }
    // Canonical lines only (proof25): the writer ends every
    // line with \n; CRLF, a missing final newline, or a
    // blank line is not a log this module wrote.
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(corrupt("log does not end with a newline"));
    }
    let mut entries: Vec<AuditEntry> = Vec::new();
    let body = text.strip_suffix('\n').unwrap_or(&text);
    for line in if body.is_empty() && text.is_empty() {
        Vec::new()
    } else {
        body.split('\n').collect()
    } {
        if line.is_empty() {
            return Err(corrupt("blank line"));
        }
        if line.ends_with('\r') {
            return Err(corrupt("CRLF line ending"));
        }
        let mut fields = line.split('\t');
        let (Some(secs), Some(actor), Some(policy_id), Some(verdict), Some(value), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(corrupt(
                "line is not secs<TAB>actor<TAB>policy_id<TAB>verdict<TAB>value",
            ));
        };
        if secs.is_empty()
            || !secs.bytes().all(|c| c.is_ascii_digit())
            || (secs.len() > 1 && secs.starts_with('0'))
        {
            return Err(corrupt("secs is not a canonical decimal count"));
        }
        let secs: i64 = secs.parse().map_err(|_| corrupt("secs overflows"))?;
        validate_field("actor", actor, MAX_ACTOR_LEN).map_err(|_| corrupt("invalid actor"))?;
        validate_field("policy_id", policy_id, MAX_POLICY_ID_LEN)
            .map_err(|_| corrupt("invalid policy_id"))?;
        let verdict = AuditVerdict::parse(verdict).ok_or_else(|| corrupt("invalid verdict"))?;
        let value = match (verdict, value) {
            (_, "-") => None,
            (AuditVerdict::Allowed, v) => {
                validate_value(v).map_err(|_| corrupt("invalid value"))?;
                Some(v.to_string())
            }
            // Only an allowed gate carries a value; anything
            // else was not written by this module.
            _ => return Err(corrupt("non-allowed verdict carries a value")),
        };
        entries.push(AuditEntry {
            secs,
            actor: actor.to_string(),
            policy_id: policy_id.to_string(),
            verdict,
            value,
        });
        if entries.len() > MAX_LINES {
            return Err(corrupt("log exceeds the line cap"));
        }
    }
    Ok(entries)
}

fn serialize(entries: &[AuditEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.secs,
            e.actor,
            e.policy_id,
            e.verdict.as_str(),
            e.value.as_deref().unwrap_or("-")
        ));
    }
    out
}

/// Append one decision to the audit log, rotating first if
/// the append would exceed the line or byte cap (oldest
/// entries dropped, newest half kept; the new entry is
/// always kept).
///
/// All fields are validated before the file is touched: an
/// invalid actor, policy id, value, or negative `now_secs`
/// is an error and nothing is written. A corrupt or hostile
/// existing log is likewise an error and is left untouched.
pub fn record_decision(
    roots: &BackendRoots,
    now_secs: i64,
    policy_id: &str,
    gate: &PolicyGate,
    actor: &str,
) -> io::Result<()> {
    if now_secs < 0 {
        return Err(invalid_input(format!(
            "invalid audit secs: {now_secs} (epoch seconds)"
        )));
    }
    validate_field("actor", actor, MAX_ACTOR_LEN)?;
    validate_field("policy_id", policy_id, MAX_POLICY_ID_LEN)?;
    let (verdict, value) = match gate {
        PolicyGate::Allowed(value) => {
            if let Some(value) = value {
                validate_value(value)?;
            }
            (AuditVerdict::Allowed, value.clone())
        }
        PolicyGate::Denied => (AuditVerdict::Denied, None),
        PolicyGate::Unconfigured => (AuditVerdict::Unconfigured, None),
    };
    let mut entries = load_entries(roots)?;
    entries.push(AuditEntry {
        secs: now_secs,
        actor: actor.to_string(),
        policy_id: policy_id.to_string(),
        verdict,
        value,
    });
    if entries.len() > MAX_LINES || serialize(&entries).len() > MAX_BYTES {
        let keep = (MAX_LINES / 2).min(entries.len());
        entries.drain(..entries.len() - keep);
        // Long lines can still exceed the byte cap at half
        // the line cap; shed oldest halves until it fits.
        // A single entry is far below the cap, so this ends
        // with at least the newest entry kept.
        while entries.len() > 1 && serialize(&entries).len() > MAX_BYTES {
            let keep = (entries.len() / 2).max(1);
            entries.drain(..entries.len() - keep);
        }
    }
    write_atomic_0600(&audit_file(roots), &serialize(&entries)).map_err(io::Error::other)
}

/// Every entry in the log, oldest first. A missing log reads
/// as empty; a corrupt one is an error, never a partial or
/// guessed history.
pub fn read_decisions(roots: &BackendRoots) -> io::Result<Vec<AuditEntry>> {
    load_entries(roots)
}

/// Keep only the newest `keep` decisions, returning how many
/// were removed. A corrupt/hostile log refuses and is left
/// untouched (evidence is never pruned away by guessing);
/// `keep` past the line cap refuses instead of silently
/// meaning "keep everything".
pub fn prune_decisions(roots: &BackendRoots, keep: usize) -> io::Result<usize> {
    if keep > MAX_LINES {
        return Err(invalid_input(format!(
            "invalid prune keep: {keep} (at most {MAX_LINES})"
        )));
    }
    let mut entries = load_entries(roots)?;
    if entries.len() <= keep {
        return Ok(0);
    }
    let removed = entries.len() - keep;
    entries.drain(..removed);
    write_atomic_0600(&audit_file(roots), &serialize(&entries)).map_err(io::Error::other)?;
    Ok(removed)
}

/// Decision counts split by verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictCounts {
    pub allowed: usize,
    pub denied: usize,
    pub unconfigured: usize,
}

impl VerdictCounts {
    fn add(&mut self, verdict: AuditVerdict) {
        match verdict {
            AuditVerdict::Allowed => self.allowed = self.allowed.saturating_add(1),
            AuditVerdict::Denied => self.denied = self.denied.saturating_add(1),
            AuditVerdict::Unconfigured => self.unconfigured = self.unconfigured.saturating_add(1),
        }
    }

    pub fn total(&self) -> usize {
        self.allowed
            .saturating_add(self.denied)
            .saturating_add(self.unconfigured)
    }
}

/// Counts over a set of entries: overall by verdict, and
/// per policy id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditSummary {
    pub total: usize,
    pub by_verdict: VerdictCounts,
    pub by_policy: BTreeMap<String, VerdictCounts>,
}

pub fn summarize(entries: &[AuditEntry]) -> AuditSummary {
    let mut summary = AuditSummary::default();
    for entry in entries {
        summary.total += 1;
        summary.by_verdict.add(entry.verdict);
        summary
            .by_policy
            .entry(entry.policy_id.clone())
            .or_default()
            .add(entry.verdict);
    }
    summary
}

/// `agent_access_allowed` with an audit trail: consults the
/// `agent.access` gate once (only an explicit `Denied`
/// denies, exactly as `agent_access_allowed`), records the
/// decision under `actor`, and returns the verdict together
/// with the audit result.
///
/// An audit failure does not change the verdict — the gate
/// has already answered — but it is returned, not swallowed,
/// so a caller that requires a trail can fail closed on the
/// `Err` itself.
pub fn agent_access_audited(
    roots: &BackendRoots,
    now_secs: i64,
    actor: &str,
) -> (bool, io::Result<()>) {
    let gate = policy_gate(roots, "agent.access");
    let allowed = gate != PolicyGate::Denied;
    let audit = record_decision(roots, now_secs, "agent.access", &gate, actor);
    (allowed, audit)
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_bidi_actor_and_value_refused() {
        let r = roots("bidi");
        for actor in ["agent\u{202e}evil", "agent\u{200b}", "\u{2066}agent"] {
            assert!(
                record_decision(&r, 100, "agent.access", &PolicyGate::Denied, actor).is_err(),
                "{actor:?}"
            );
        }
        assert!(record_decision(
            &r,
            100,
            "agent.access",
            &PolicyGate::Allowed(Some("confirm\u{202e}".into())),
            "agent"
        )
        .is_err());
        assert!(!audit_file(&r).exists());
    }

    #[test]
    fn proof8_verdict_counts_saturate() {
        let counts = VerdictCounts {
            allowed: usize::MAX,
            denied: 1,
            unconfigured: 1,
        };
        assert_eq!(counts.total(), usize::MAX);
    }
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-policyaudit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn entry(
        secs: i64,
        actor: &str,
        policy_id: &str,
        verdict: AuditVerdict,
        value: Option<&str>,
    ) -> AuditEntry {
        AuditEntry {
            secs,
            actor: actor.to_string(),
            policy_id: policy_id.to_string(),
            verdict,
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn record_and_read_round_trip() {
        let r = roots("roundtrip");
        // Missing log reads as empty; recording creates it.
        assert_eq!(read_decisions(&r).unwrap(), Vec::new());
        record_decision(
            &r,
            100,
            "agent.access",
            &PolicyGate::Allowed(Some("confirm".into())),
            "facade",
        )
        .unwrap();
        record_decision(
            &r,
            101,
            "agent.access",
            &PolicyGate::Allowed(None),
            "facade",
        )
        .unwrap();
        record_decision(&r, 102, "agent.access", &PolicyGate::Denied, "facade").unwrap();
        record_decision(
            &r,
            103,
            "no.such.policy",
            &PolicyGate::Unconfigured,
            "settings",
        )
        .unwrap();
        assert_eq!(
            read_decisions(&r).unwrap(),
            vec![
                entry(
                    100,
                    "facade",
                    "agent.access",
                    AuditVerdict::Allowed,
                    Some("confirm")
                ),
                entry(101, "facade", "agent.access", AuditVerdict::Allowed, None),
                entry(102, "facade", "agent.access", AuditVerdict::Denied, None),
                entry(
                    103,
                    "settings",
                    "no.such.policy",
                    AuditVerdict::Unconfigured,
                    None
                ),
            ]
        );
        // Strict line format, dash for no value.
        let text = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert_eq!(
            text,
            "100\tfacade\tagent.access\tallowed\tconfirm\n\
             101\tfacade\tagent.access\tallowed\t-\n\
             102\tfacade\tagent.access\tdenied\t-\n\
             103\tsettings\tno.such.policy\tunconfigured\t-\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(audit_file(&r))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn rotation_by_lines_keeps_newest_half() {
        let r = roots("rotate-lines");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let mut seed = String::new();
        for secs in 0..MAX_LINES {
            seed.push_str(&format!("{secs}\tactor\tpolicy\tdenied\t-\n"));
        }
        std::fs::write(audit_file(&r), &seed).unwrap();
        // The append crosses the line cap: oldest half drops.
        record_decision(&r, 1000, "policy", &PolicyGate::Denied, "actor").unwrap();
        let entries = read_decisions(&r).unwrap();
        assert_eq!(entries.len(), MAX_LINES / 2);
        assert_eq!(entries.first().unwrap().secs, 501);
        assert_eq!(entries.last().unwrap().secs, 1000);
        // The log then grows normally again.
        record_decision(&r, 1001, "policy", &PolicyGate::Denied, "actor").unwrap();
        assert_eq!(read_decisions(&r).unwrap().len(), MAX_LINES / 2 + 1);
    }

    #[test]
    fn rotation_by_bytes_keeps_newest_within_cap() {
        let r = roots("rotate-bytes");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        // Longest valid fields, so the byte cap bites well
        // before the line cap.
        let actor = "a".repeat(MAX_ACTOR_LEN);
        let policy = "p".repeat(MAX_POLICY_ID_LEN);
        let value = "v".repeat(MAX_VALUE_LEN);
        let line = format!("100000\t{actor}\t{policy}\tallowed\t{value}\n");
        let count = MAX_BYTES / line.len();
        assert!(count < MAX_LINES, "byte cap must bite first: {count}");
        let seed = line.repeat(count);
        assert!(seed.len() <= MAX_BYTES);
        assert!(seed.len() + line.len() > MAX_BYTES);
        std::fs::write(audit_file(&r), &seed).unwrap();
        record_decision(
            &r,
            200_000,
            &policy,
            &PolicyGate::Allowed(Some(value)),
            &actor,
        )
        .unwrap();
        let text = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert!(text.len() <= MAX_BYTES, "{} bytes", text.len());
        let entries = read_decisions(&r).unwrap();
        assert!(entries.len() < count + 1, "rotation dropped entries");
        assert_eq!(entries.last().unwrap().secs, 200_000);
    }

    #[test]
    fn corrupt_log_errors_and_is_left_untouched() {
        let mut cases: Vec<(&str, String)> = vec![
            ("garbage", "not an audit line\n".into()),
            ("bad-verdict", "100\tactor\tpolicy\tmaybe\t-\n".into()),
            ("denied-value", "100\tactor\tpolicy\tdenied\tyes\n".into()),
            (
                "unconfigured-value",
                "100\tactor\tpolicy\tunconfigured\tyes\n".into(),
            ),
            ("neg-secs", "-5\tactor\tpolicy\tdenied\t-\n".into()),
            ("bad-secs", "soon\tactor\tpolicy\tdenied\t-\n".into()),
            (
                "overflow-secs",
                "99999999999999999999\tactor\tpolicy\tdenied\t-\n".into(),
            ),
            (
                "extra-field",
                "100\tactor\tpolicy\tdenied\t-\textra\n".into(),
            ),
            ("missing-field", "100\tactor\tpolicy\tdenied\n".into()),
            ("blank-line", "100\tactor\tpolicy\tdenied\t-\n\n".into()),
            ("bad-actor", "100\t actor\tpolicy\tdenied\t-\n".into()),
            (
                "dash-value-allowed",
                "100\tactor\tpolicy\tallowed\t-\n".into(),
            ), // valid: no value
        ];
        // Oversize and over-line-cap logs are corrupt too.
        cases.push(("oversize", "x".repeat(MAX_BYTES + 1)));
        let mut many = String::new();
        for secs in 0..=MAX_LINES {
            many.push_str(&format!("{secs}\tactor\tpolicy\tdenied\t-\n"));
        }
        cases.push(("too-many-lines", many));
        for (tag, body) in cases {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(audit_file(&r), &body).unwrap();
            if tag == "dash-value-allowed" {
                // The one valid case: allowed with no value.
                assert_eq!(read_decisions(&r).unwrap().len(), 1);
                continue;
            }
            assert!(read_decisions(&r).is_err(), "{tag}");
            assert!(
                record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err(),
                "{tag}"
            );
            // Evidence preserved byte for byte.
            assert_eq!(
                std::fs::read_to_string(audit_file(&r)).unwrap(),
                body,
                "{tag}"
            );
        }
        // A directory at the log path is not a regular file.
        let r = roots("dirtarget");
        std::fs::create_dir_all(audit_file(&r)).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_target_and_parent_refused_victim_intact() {
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "100\tactor\tpolicy\tdenied\t-\n").unwrap();
        std::os::unix::fs::symlink(&victim, audit_file(&r)).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "100\tactor\tpolicy\tdenied\t-\n"
        );
        // Symlinked state dir: the log cannot be redirected
        // into the victim directory.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
        assert!(!victim_dir.join("policy-audit.txt").exists());
    }

    #[test]
    fn sanitization_refusals_write_nothing() {
        let r = roots("sanitize");
        let long_actor = "a".repeat(MAX_ACTOR_LEN + 1);
        let long_policy = "p".repeat(MAX_POLICY_ID_LEN + 1);
        let long_value = "v".repeat(MAX_VALUE_LEN + 1);
        for actor in [
            "",
            "a\tb",
            "a\nb",
            "a\rb",
            "a\u{7}b",
            " actor",
            "actor ",
            &long_actor,
        ] {
            assert!(
                record_decision(&r, 100, "policy", &PolicyGate::Denied, actor).is_err(),
                "actor {actor:?}"
            );
        }
        for policy in ["", "a\tb", "a\nb", " policy", "policy ", &long_policy] {
            assert!(
                record_decision(&r, 100, policy, &PolicyGate::Denied, "actor").is_err(),
                "policy {policy:?}"
            );
        }
        for value in [
            "",
            "-",
            "a\tb",
            "a\nb",
            "a\u{7}b",
            " value",
            "value ",
            &long_value,
        ] {
            assert!(
                record_decision(
                    &r,
                    100,
                    "policy",
                    &PolicyGate::Allowed(Some(value.into())),
                    "actor",
                )
                .is_err(),
                "value {value:?}"
            );
        }
        assert!(record_decision(&r, -1, "policy", &PolicyGate::Denied, "actor").is_err());
        // Refusals never created the log.
        assert!(!audit_file(&r).exists());
        // And against an existing log they change nothing.
        record_decision(&r, 100, "policy", &PolicyGate::Denied, "actor").unwrap();
        let before = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert!(record_decision(
            &r,
            101,
            "policy",
            &PolicyGate::Allowed(Some("a\tb".into())),
            "actor",
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(audit_file(&r)).unwrap(), before);
    }

    #[test]
    fn summary_counts_by_verdict_and_policy() {
        let entries = vec![
            entry(1, "a", "agent.access", AuditVerdict::Allowed, None),
            entry(2, "a", "agent.access", AuditVerdict::Denied, None),
            entry(3, "b", "agent.access", AuditVerdict::Denied, None),
            entry(4, "a", "other.policy", AuditVerdict::Unconfigured, None),
            entry(5, "a", "other.policy", AuditVerdict::Allowed, Some("x")),
        ];
        let s = summarize(&entries);
        assert_eq!(s.total, 5);
        assert_eq!(
            s.by_verdict,
            VerdictCounts {
                allowed: 2,
                denied: 2,
                unconfigured: 1
            }
        );
        assert_eq!(s.by_verdict.total(), 5);
        assert_eq!(
            s.by_policy["agent.access"],
            VerdictCounts {
                allowed: 1,
                denied: 2,
                unconfigured: 0
            }
        );
        assert_eq!(
            s.by_policy["other.policy"],
            VerdictCounts {
                allowed: 1,
                denied: 0,
                unconfigured: 1
            }
        );
        assert_eq!(summarize(&[]), AuditSummary::default());
    }

    fn seed_policy(r: &BackendRoots, state: crate::settings_policy::PolicyState) {
        let mut s = crate::settings_policy::PolicySettings::default();
        s.set
            .set(
                crate::settings_policy::PolicyScope::Computer,
                "agent.access",
                state,
            )
            .unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "policy"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn agent_access_audited_allowed_denied_unconfigured() {
        let r = roots("audited");
        // Unconfigured: allowed (confirmation-gated behaviour
        // preserved), and the audit line says unconfigured.
        let (allowed, audit) = agent_access_audited(&r, 100, "facade");
        assert!(allowed);
        audit.unwrap();
        seed_policy(&r, crate::settings_policy::PolicyState::Disabled);
        let (allowed, audit) = agent_access_audited(&r, 101, "facade");
        assert!(!allowed);
        audit.unwrap();
        seed_policy(&r, crate::settings_policy::PolicyState::Enabled(None));
        let (allowed, audit) = agent_access_audited(&r, 102, "facade");
        assert!(allowed);
        audit.unwrap();
        assert_eq!(
            read_decisions(&r).unwrap(),
            vec![
                entry(
                    100,
                    "facade",
                    "agent.access",
                    AuditVerdict::Unconfigured,
                    None
                ),
                entry(101, "facade", "agent.access", AuditVerdict::Denied, None),
                entry(102, "facade", "agent.access", AuditVerdict::Allowed, None),
            ]
        );
    }

    #[test]
    fn agent_access_audited_audit_failure_keeps_verdict() {
        let r = roots("audited-failure");
        seed_policy(&r, crate::settings_policy::PolicyState::Disabled);
        std::fs::write(audit_file(&r), "garbage\n").unwrap();
        // Denied stays denied; the audit error is surfaced,
        // not swallowed, and the corrupt log is untouched.
        let (allowed, audit) = agent_access_audited(&r, 100, "facade");
        assert!(!allowed);
        assert!(audit.is_err());
        assert_eq!(
            std::fs::read_to_string(audit_file(&r)).unwrap(),
            "garbage\n"
        );
        // An invalid actor likewise fails the audit only.
        let r2 = roots("audited-badactor");
        let (allowed, audit) = agent_access_audited(&r2, 100, "bad\tactor");
        assert!(allowed);
        assert!(audit.is_err());
        assert!(!audit_file(&r2).exists());
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    fn roots(tag: &str) -> BackendRoots {
        let base =
            std::env::temp_dir().join(format!("crabby-proof25-audit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }
    #[test]
    fn proof25_audit_log_canonical_lines_only() {
        for (tag, text) in [
            ("zeros", "007\tagent\tagent.access\tdenied\t-\n"),
            ("crlf", "7\tagent\tagent.access\tdenied\t-\r\n"),
            ("noeol", "7\tagent\tagent.access\tdenied\t-"),
            ("blank", "7\tagent\tagent.access\tdenied\t-\n\n"),
        ] {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(audit_file(&r), text).unwrap();
            assert!(read_decisions(&r).is_err(), "{tag}");
            let _ = std::fs::remove_dir_all(r.state_dir.parent().unwrap());
        }
        let r = roots("nbsp");
        assert!(
            record_decision(&r, 7, "agent.access", &PolicyGate::Denied, "\u{a0}agent").is_err()
        );
        assert!(
            record_decision(&r, 7, "agent.access", &PolicyGate::Denied, "agent\u{a0}x").is_err()
        );
        assert!(!audit_file(&r).exists());
    }
}
