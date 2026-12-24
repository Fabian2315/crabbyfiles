//! Mail Leap-15: IMAP mailbox quota (RFC 2087, updated by
//! RFC 9208).
//!
//! Until now Crabby Mail had a retention/storage planner that
//! could project what archiving would reclaim, but no idea what
//! the server's actual limit was: a mailbox could hit its quota
//! and start bouncing mail while the client said nothing. This
//! module is the quota surface:
//!
//! - a bounded, no-panic parser for the untagged `QUOTAROOT`
//!   and `QUOTA` responses (`GETQUOTAROOT` / `GETQUOTA` /
//!   `SETQUOTA` replies), preserving unknown resources verbatim
//!   (RFC 9208 `MAILBOX`, `ANNOTATION-STORAGE`, vendor `X-...`)
//!   instead of dropping them;
//! - pressure classification (ok / warning / critical / over)
//!   and headroom math in each resource's own unit (`STORAGE`
//!   is KiB per RFC 2087, `MESSAGE` is a count; the unit is
//!   never guessed for other resources);
//! - a persistent snapshot book ([`QuotaBook`]) stored in the
//!   local mailbox JSON like the vacation ledger, so the last
//!   server-reported quota survives restarts and is labelled
//!   with when it was fetched (stale snapshots say so);
//! - reclaim advice: how much must be freed to get back under
//!   a target percentage, which is the number the retention
//!   planner's projection can be checked against.
//!
//! The wire commands live on `ImapClient` in [`crate::protocol`]
//! (`get_quota_root`, `get_quota`, `set_quota`); the sync cycle
//! refreshes the INBOX quota root best-effort when the server
//! advertises `QUOTA` / `QUOTA=RES-*`, and a quota failure never
//! fails the sync. Honest limits: no real-server proof yet,
//! `SETQUOTA` is an admin operation most servers refuse for
//! ordinary users (the refusal is surfaced, never hidden), and
//! quota is server-reported state — local folder sizes are a
//! different number and are never presented as quota usage.

/// Bounds (Leap-2 discipline): a hostile server cannot grow
/// memory through quota responses or a hostile store file
/// through the snapshot book.
pub const MAX_QUOTA_ROOTS: usize = 64;
pub const MAX_QUOTA_RESOURCES: usize = 32;
pub const MAX_QUOTA_NAME_BYTES: usize = 128;
pub const MAX_QUOTA_SNAPSHOTS: usize = 256;
/// A snapshot older than this is labelled stale.
pub const QUOTA_STALE_AFTER_SECS: i64 = 24 * 60 * 60;

/// One quota resource: current usage and limit, in the
/// resource's own unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaResource {
    /// Upper-cased resource name (`STORAGE`, `MESSAGE`, ...).
    pub name: String,
    pub usage: u64,
    pub limit: u64,
}

impl QuotaResource {
    /// Unit label for the well-known resources; `None` for
    /// resources whose unit this client does not know (the
    /// numbers are still shown, unlabelled, never guessed).
    pub fn unit(&self) -> Option<&'static str> {
        match self.name.as_str() {
            "STORAGE" => Some("KiB"),
            "MESSAGE" | "MAILBOX" => Some("count"),
            _ => None,
        }
    }

    /// Usage as a percentage of the limit, one decimal via
    /// tenths. `None` when the limit is zero and usage is
    /// zero (no allowance, nothing used: no meaningful
    /// percentage); usage against a zero limit is over quota
    /// and reports `Some(1000)` tenths (100.0%+) via
    /// [`QuotaResource::is_over`], not a fabricated ratio.
    pub fn percent_tenths(&self) -> Option<u64> {
        if self.limit == 0 {
            return if self.usage == 0 { None } else { Some(1000) };
        }
        // u128 math: usage/limit are server-supplied u64s.
        let tenths = (self.usage as u128) * 1000 / (self.limit as u128);
        Some(tenths.min(u64::MAX as u128) as u64)
    }

    pub fn is_over(&self) -> bool {
        self.usage > self.limit
    }

    /// Remaining allowance in the resource unit; zero when at
    /// or over the limit.
    pub fn headroom(&self) -> u64 {
        self.limit.saturating_sub(self.usage)
    }

    pub fn pressure(&self) -> QuotaPressure {
        if self.is_over() {
            return QuotaPressure::Over;
        }
        match self.percent_tenths() {
            None => QuotaPressure::Ok,
            Some(t) if t >= 950 => QuotaPressure::Critical,
            Some(t) if t >= 800 => QuotaPressure::Warning,
            Some(_) => QuotaPressure::Ok,
        }
    }

    /// Amount that must be freed (in the resource unit) to get
    /// usage at or below `target_percent` of the limit. Zero
    /// when already there. A zero limit needs everything freed.
    pub fn reclaim_to_percent(&self, target_percent: u64) -> u64 {
        let target = target_percent.min(100);
        let allowed = ((self.limit as u128) * (target as u128) / 100) as u64;
        self.usage.saturating_sub(allowed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuotaPressure {
    Ok,
    Warning,
    Critical,
    Over,
}

impl QuotaPressure {
    pub fn label(self) -> &'static str {
        match self {
            QuotaPressure::Ok => "ok",
            QuotaPressure::Warning => "warning",
            QuotaPressure::Critical => "critical",
            QuotaPressure::Over => "over quota",
        }
    }
}

/// The quota for one quota root (RFC 2087: a root may cover
/// several mailboxes; the root name is server-chosen, often
/// empty or `#user`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailboxQuota {
    pub root: String,
    pub resources: Vec<QuotaResource>,
}

impl MailboxQuota {
    pub fn resource(&self, name: &str) -> Option<&QuotaResource> {
        self.resources
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(name))
    }

    /// Worst pressure across resources; `Ok` when the server
    /// reported no resources (nothing to warn about, and the
    /// absence is visible in `resources` being empty).
    pub fn pressure(&self) -> QuotaPressure {
        self.resources
            .iter()
            .map(QuotaResource::pressure)
            .max()
            .unwrap_or(QuotaPressure::Ok)
    }

    pub fn summary(&self) -> String {
        if self.resources.is_empty() {
            return format!("quota root {:?}: no resources reported", self.root);
        }
        let parts: Vec<String> = self
            .resources
            .iter()
            .map(|r| match r.percent_tenths() {
                Some(t) => format!(
                    "{} {}/{} ({}.{}%)",
                    r.name,
                    r.usage,
                    r.limit,
                    t / 10,
                    t % 10
                ),
                None => format!("{} {}/{}", r.name, r.usage, r.limit),
            })
            .collect();
        format!(
            "quota root {:?}: {} [{}]",
            self.root,
            parts.join(", "),
            self.pressure().label()
        )
    }
}

/// Which quota roots govern one mailbox (untagged `QUOTAROOT`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaRoot {
    pub mailbox: String,
    pub roots: Vec<String>,
}

// ---------------- response parsing ----------------

/// Parse a quoted-string or atom at the start of `s`.
/// Returns (value, remainder). Atoms run to the next space or
/// parenthesis; quoted strings honour `\\` escapes. Bounded:
/// values over [`MAX_QUOTA_NAME_BYTES`] are refused.
fn parse_string_or_atom(s: &str) -> Option<(String, &str)> {
    // No leading-whitespace repair: callers consume exactly one
    // SP separator, so padding here is a malformed line.
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    // IMAP quoted-specials are DQUOTE and backslash
                    // only; "\t" is not an escape, it is junk.
                    let (_, next) = chars.next()?;
                    if next != '"' && next != '\\' {
                        return None;
                    }
                    out.push(next);
                }
                '"' => {
                    if out.len() > MAX_QUOTA_NAME_BYTES {
                        return None;
                    }
                    return Some((out, &rest[i + 1..]));
                }
                c if c.is_control() || crate::is_invisible_format(c) => return None,
                c => out.push(c),
            }
            if out.len() > MAX_QUOTA_NAME_BYTES {
                return None;
            }
        }
        None
    } else {
        let end = s
            .find(|c: char| c == ' ' || c == '(' || c == ')')
            .unwrap_or(s.len());
        if end == 0 || end > MAX_QUOTA_NAME_BYTES {
            return None;
        }
        let atom = &s[..end];
        // IMAP atom-specials plus controls, whitespace (NBSP
        // included), and invisible format characters mint no atom.
        if atom.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || crate::is_invisible_format(c)
                || matches!(c, '(' | ')' | '{' | '%' | '*' | '"' | '\\' | ']')
        }) {
            return None;
        }
        Some((atom.to_string(), &s[end..]))
    }
}

/// Canonical unsigned decimal: digits only, no sign, no leading
/// zero unless the value is exactly zero.
fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn parse_canonical_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Exact `* <KEYWORD> ` prefix: single SP separators, keyword a
/// whole token, no leading padding.
fn strip_untagged_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let prefix_len = 2 + keyword.len() + 1;
    let head = line.get(..prefix_len)?;
    // The keyword prefix is pure ASCII; a multibyte char
    // inside it must refuse, never slice mid-char.
    if !head.is_ascii()
        || !head[..2].eq("* ")
        || !head[2..2 + keyword.len()].eq_ignore_ascii_case(keyword)
        || !head.ends_with(' ')
    {
        return None;
    }
    Some(&line[prefix_len..])
}

fn valid_resource_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_QUOTA_NAME_BYTES
        && name
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '(' && c != ')' && c != '"' && c != '%')
}

/// Parse one untagged `* QUOTA <root> (<resource> <usage>
/// <limit> ...)` line. `None` for any other line or a
/// malformed one: a garbled quota line is ignored, never
/// half-trusted. Duplicate resources keep the last report.
pub fn parse_quota_response(line: &str) -> Option<MailboxQuota> {
    let rest = strip_untagged_keyword(line, "QUOTA")?;
    let (root, rest) = parse_string_or_atom(rest)?;
    let inner = rest.strip_prefix(" (")?.strip_suffix(')')?;
    let mut resources: Vec<QuotaResource> = Vec::new();
    if !inner.is_empty() {
        // Single-SP token grammar: tabs, NBSP, doubled or edge
        // spaces are a malformed line, never repaired.
        let tokens: Vec<&str> = inner.split(' ').collect();
        if tokens.len() % 3 != 0 || tokens.iter().any(|t| t.is_empty()) {
            return None;
        }
        for triple in tokens.chunks_exact(3) {
            let (name, usage, limit) = (triple[0], triple[1], triple[2]);
            if !valid_resource_name(name) {
                return None;
            }
            let resource = QuotaResource {
                name: name.to_ascii_uppercase(),
                usage: parse_canonical_u64(usage)?,
                limit: parse_canonical_u64(limit)?,
            };
            if let Some(existing) = resources.iter_mut().find(|r| r.name == resource.name) {
                *existing = resource;
            } else {
                if resources.len() >= MAX_QUOTA_RESOURCES {
                    return None;
                }
                resources.push(resource);
            }
        }
    }
    Some(MailboxQuota { root, resources })
}

/// Parse one untagged `* QUOTAROOT <mailbox> [<root> ...]`
/// line. A mailbox with no quota roots is a valid answer
/// (empty `roots`), distinct from a malformed line.
pub fn parse_quotaroot_response(line: &str) -> Option<QuotaRoot> {
    let rest = strip_untagged_keyword(line, "QUOTAROOT")?;
    let (mailbox, mut rest) = parse_string_or_atom(rest)?;
    let mut roots = Vec::new();
    while !rest.is_empty() {
        rest = rest.strip_prefix(' ')?;
        let (root, tail) = parse_string_or_atom(rest)?;
        if roots.len() >= MAX_QUOTA_ROOTS {
            return None;
        }
        if !roots.contains(&root) {
            roots.push(root);
        }
        rest = tail;
    }
    Some(QuotaRoot { mailbox, roots })
}

/// Collect every quota line from a command's untagged
/// responses, bounded. Malformed quota lines are skipped
/// (counted nowhere: the caller sees what parsed).
pub fn parse_quota_responses(lines: &[String]) -> (Vec<QuotaRoot>, Vec<MailboxQuota>) {
    let mut roots = Vec::new();
    let mut quotas = Vec::new();
    for line in lines.iter().take(4096) {
        if let Some(qr) = parse_quotaroot_response(line) {
            if roots.len() < MAX_QUOTA_ROOTS {
                roots.push(qr);
            }
        } else if let Some(q) = parse_quota_response(line) {
            if quotas.len() < MAX_QUOTA_ROOTS {
                quotas.push(q);
            }
        }
    }
    (roots, quotas)
}

/// Resource names a server advertises via RFC 9208
/// `QUOTA=RES-<name>` capabilities, upper-cased. Plain `QUOTA`
/// (RFC 2087) advertises no names and yields an empty list.
pub fn quota_resources_from_capabilities(capabilities: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for cap in capabilities.iter().take(256) {
        if let Some(name) = cap
            .to_ascii_uppercase()
            .strip_prefix("QUOTA=RES-")
            .map(str::to_string)
        {
            if valid_resource_name(&name) && !out.contains(&name) && out.len() < MAX_QUOTA_RESOURCES
            {
                out.push(name);
            }
        }
    }
    out
}

/// True when the capability list offers quota at all: plain
/// `QUOTA` (RFC 2087) or any `QUOTA=RES-*` (RFC 9208, which
/// replaced the plain token on newer servers).
pub fn capabilities_offer_quota(capabilities: &[String]) -> bool {
    capabilities.iter().any(|c| {
        let upper = c.to_ascii_uppercase();
        upper == "QUOTA"
            || upper
                .strip_prefix("QUOTA=RES-")
                .is_some_and(valid_resource_name)
    })
}

/// Validate a `SETQUOTA` request locally: resource names must
/// be atoms the server could accept, the list non-empty and
/// bounded, no duplicates. Limits are u64 by construction.
pub fn validate_setquota(resources: &[(String, u64)]) -> Result<(), String> {
    if resources.is_empty() {
        return Err("SETQUOTA needs at least one resource".into());
    }
    if resources.len() > MAX_QUOTA_RESOURCES {
        return Err(format!(
            "SETQUOTA names {} resources, over the {MAX_QUOTA_RESOURCES} bound",
            resources.len()
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    for (name, _) in resources {
        if !valid_resource_name(name) {
            return Err(format!("invalid quota resource name {name:?}"));
        }
        let upper = name.to_ascii_uppercase();
        if seen.contains(&upper) {
            return Err(format!("duplicate quota resource {upper}"));
        }
        seen.push(upper);
    }
    Ok(())
}

// ---------------- persistent snapshots ----------------

/// One server-reported quota, stamped with when it was
/// fetched. This is the only quota state persisted; it is
/// server truth as of `fetched_at_unix`, never recomputed
/// from local folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub account_id: String,
    /// Mailbox the root was discovered through (`INBOX`).
    pub mailbox: String,
    pub quota: MailboxQuota,
    pub fetched_at_unix: i64,
}

impl QuotaSnapshot {
    pub fn is_stale(&self, now_unix: i64) -> bool {
        now_unix.saturating_sub(self.fetched_at_unix) > QUOTA_STALE_AFTER_SECS
            || self.fetched_at_unix > now_unix.saturating_add(QUOTA_STALE_AFTER_SECS)
    }

    pub fn summary(&self, now_unix: i64) -> String {
        let stale = if self.is_stale(now_unix) {
            " (stale)"
        } else {
            ""
        };
        format!("{}{}", self.quota.summary(), stale)
    }
}

/// All quota snapshots, one per (account, root). Serialized
/// into the mailbox JSON as one string field, like the
/// vacation ledger; deserialization is hostile-input safe
/// (bad lines skipped, caps enforced, never panics).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaBook {
    pub snapshots: Vec<QuotaSnapshot>,
}

fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

impl QuotaBook {
    /// Insert or replace the snapshot for its (account, root).
    /// Bounded: a full book drops the oldest snapshot rather
    /// than growing without limit.
    pub fn upsert(&mut self, snapshot: QuotaSnapshot) {
        if let Some(existing) = self
            .snapshots
            .iter_mut()
            .find(|s| s.account_id == snapshot.account_id && s.quota.root == snapshot.quota.root)
        {
            *existing = snapshot;
            return;
        }
        if self.snapshots.len() >= MAX_QUOTA_SNAPSHOTS {
            self.snapshots.remove(0);
        }
        self.snapshots.push(snapshot);
    }

    pub fn for_account<'a>(&'a self, account_id: &str) -> Vec<&'a QuotaSnapshot> {
        self.snapshots
            .iter()
            .filter(|s| s.account_id == account_id)
            .collect()
    }

    /// Worst pressure for an account, `None` when no snapshot
    /// has ever been fetched (unknown is not "ok").
    pub fn worst_pressure(&self, account_id: &str) -> Option<QuotaPressure> {
        self.for_account(account_id)
            .iter()
            .map(|s| s.quota.pressure())
            .max()
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-quota\tv1\n");
        for snap in self.snapshots.iter().take(MAX_QUOTA_SNAPSHOTS) {
            out.push_str(&format!(
                "snap\t{}\t{}\t{}\t{}\n",
                escape_field(&snap.account_id),
                escape_field(&snap.mailbox),
                escape_field(&snap.quota.root),
                snap.fetched_at_unix
            ));
            for r in snap.quota.resources.iter().take(MAX_QUOTA_RESOURCES) {
                out.push_str(&format!(
                    "res\t{}\t{}\t{}\n",
                    escape_field(&r.name),
                    r.usage,
                    r.limit
                ));
            }
        }
        out
    }

    pub fn deserialize(text: &str) -> QuotaBook {
        // Exact writer format: the header is required, lines are
        // LF-terminated with no blanks/CRs, numerics canonical,
        // and any malformed line poisons its whole snapshot
        // rather than stacking a partial one.
        let mut book = QuotaBook::default();
        if !text.ends_with('\n') || text.contains('\r') {
            return book;
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-quota\tv1") {
            return book;
        }
        let field_ok = |value: &str| {
            value.len() <= MAX_QUOTA_NAME_BYTES
                && value.chars().all(|c| {
                    !crate::is_invisible_format(c)
                        && (!c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                })
        };
        let mut current: Option<QuotaSnapshot> = None;
        let mut poisoned = false;
        let mut seen: Vec<(String, String)> = Vec::new();
        for line in lines.take(8192) {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["snap", account, mailbox, root, fetched] => {
                    if let Some(done) = current.take() {
                        if !poisoned {
                            book.upsert(done);
                        }
                    }
                    poisoned = false;
                    let parsed = (|| {
                        let account_id = unescape_field(account)?;
                        let mailbox = unescape_field(mailbox)?;
                        let root = unescape_field(root)?;
                        if !field_ok(&account_id) || !field_ok(&mailbox) || !field_ok(&root) {
                            return None;
                        }
                        let fetched_at_unix = parse_canonical_i64(fetched)?;
                        let key = (account_id.clone(), root.clone());
                        if seen.contains(&key) {
                            return None;
                        }
                        seen.push(key);
                        Some(QuotaSnapshot {
                            account_id,
                            mailbox,
                            quota: MailboxQuota {
                                root,
                                resources: Vec::new(),
                            },
                            fetched_at_unix,
                        })
                    })();
                    match parsed {
                        Some(snap) => current = Some(snap),
                        None => poisoned = true,
                    }
                }
                ["res", name, usage, limit] => {
                    let ok = (|| {
                        let snap = current.as_mut()?;
                        let name = unescape_field(name)?;
                        // Writer stores the upper-cased name verbatim.
                        if !valid_resource_name(&name)
                            || name != name.to_ascii_uppercase()
                            || snap.quota.resources.iter().any(|r| r.name == name)
                            || snap.quota.resources.len() >= MAX_QUOTA_RESOURCES
                        {
                            return None;
                        }
                        snap.quota.resources.push(QuotaResource {
                            name,
                            usage: parse_canonical_u64(usage)?,
                            limit: parse_canonical_u64(limit)?,
                        });
                        Some(())
                    })();
                    if ok.is_none() {
                        poisoned = true;
                    }
                }
                _ => poisoned = true,
            }
        }
        if let Some(done) = current.take() {
            if !poisoned {
                book.upsert(done);
            }
        }
        book
    }
}

/// Reclaim advice for the storage resource of a snapshot:
/// bytes to free to reach `target_percent`, converting the
/// RFC 2087 KiB unit. `None` when the snapshot has no
/// `STORAGE` resource (advice would be a guess).
pub fn storage_reclaim_bytes(snapshot: &QuotaSnapshot, target_percent: u64) -> Option<u64> {
    let storage = snapshot.quota.resource("STORAGE")?;
    Some(
        storage
            .reclaim_to_percent(target_percent)
            .saturating_mul(1024),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc2087_examples() {
        let qr = parse_quotaroot_response("* QUOTAROOT INBOX \"\"").unwrap();
        assert_eq!(qr.mailbox, "INBOX");
        assert_eq!(qr.roots, vec!["".to_string()]);
        let q = parse_quota_response("* QUOTA \"\" (STORAGE 10 512)").unwrap();
        assert_eq!(q.root, "");
        assert_eq!(q.resources[0].usage, 10);
        assert_eq!(q.resources[0].limit, 512);
        let qr2 = parse_quotaroot_response("* QUOTAROOT \"INBOX\" \"#user/alice\" \"#group/beta\"")
            .unwrap();
        assert_eq!(qr2.roots.len(), 2);
        let q2 = parse_quota_response(
            "* QUOTA \"#user/alice\" (STORAGE 1048576 2097152 MESSAGE 900 1000)",
        )
        .unwrap();
        assert_eq!(q2.resources.len(), 2);
        assert_eq!(q2.resource("message").unwrap().percent_tenths(), Some(900));
        assert_eq!(q2.pressure(), QuotaPressure::Warning);
    }

    #[test]
    fn quotaroot_is_not_quota_and_vice_versa() {
        assert!(parse_quota_response("* QUOTAROOT INBOX \"\"").is_none());
        assert!(parse_quotaroot_response("* QUOTA \"\" (STORAGE 1 2)").is_none());
        assert!(parse_quota_response("* QUOTAX \"\" (STORAGE 1 2)").is_none());
        assert!(parse_quota_response("* EXISTS 3").is_none());
    }

    #[test]
    fn malformed_lines_are_refused_not_half_trusted() {
        for bad in [
            "* QUOTA \"\" (STORAGE 10)",
            "* QUOTA \"\" (STORAGE ten 512)",
            "* QUOTA \"\" (STORAGE -1 512)",
            "* QUOTA \"\" (STORAGE 10 512",
            "* QUOTA \"unterminated (STORAGE 10 512)",
            "* QUOTA \"\" (STOR AGE 10 512)",
            "* QUOTA \"\" (STORAGE 10 512 EXTRA)",
        ] {
            assert!(parse_quota_response(bad).is_none(), "{bad}");
        }
        // Empty resource list is a valid server answer.
        let empty = parse_quota_response("* QUOTA \"#user\" ()").unwrap();
        assert!(empty.resources.is_empty());
        assert_eq!(empty.pressure(), QuotaPressure::Ok);
    }

    #[test]
    fn unknown_resources_preserved_and_duplicates_last_wins() {
        let q = parse_quota_response(
            "* QUOTA root (STORAGE 1 2 X-VENDOR-THING 3 4 STORAGE 5 6 MAILBOX 7 8)",
        )
        .unwrap();
        assert_eq!(q.resources.len(), 3);
        assert_eq!(q.resource("STORAGE").unwrap().usage, 5);
        assert_eq!(q.resource("X-VENDOR-THING").unwrap().unit(), None);
        assert_eq!(q.resource("MAILBOX").unwrap().unit(), Some("count"));
    }

    #[test]
    fn pressure_and_reclaim_math() {
        let r = |usage, limit| QuotaResource {
            name: "STORAGE".into(),
            usage,
            limit,
        };
        assert_eq!(r(50, 100).pressure(), QuotaPressure::Ok);
        assert_eq!(r(80, 100).pressure(), QuotaPressure::Warning);
        assert_eq!(r(95, 100).pressure(), QuotaPressure::Critical);
        assert_eq!(r(101, 100).pressure(), QuotaPressure::Over);
        assert_eq!(r(0, 0).percent_tenths(), None);
        assert_eq!(r(1, 0).pressure(), QuotaPressure::Over);
        assert_eq!(r(90, 100).reclaim_to_percent(80), 10);
        assert_eq!(r(50, 100).reclaim_to_percent(80), 0);
        assert_eq!(r(50, 0).reclaim_to_percent(80), 50);
        assert_eq!(r(u64::MAX, u64::MAX).percent_tenths(), Some(1000));
        assert_eq!(r(90, 100).headroom(), 10);
    }

    #[test]
    fn capabilities_rfc9208() {
        let caps = vec![
            "IMAP4rev1".to_string(),
            "QUOTA=RES-STORAGE".to_string(),
            "QUOTA=RES-MESSAGE".to_string(),
        ];
        assert!(capabilities_offer_quota(&caps));
        assert_eq!(
            quota_resources_from_capabilities(&caps),
            vec!["STORAGE".to_string(), "MESSAGE".to_string()]
        );
        assert!(capabilities_offer_quota(&["QUOTA".to_string()]));
        assert!(!capabilities_offer_quota(&["IDLE".to_string()]));
    }

    #[test]
    fn setquota_validation() {
        assert!(validate_setquota(&[("STORAGE".into(), 1024)]).is_ok());
        assert!(validate_setquota(&[]).is_err());
        assert!(validate_setquota(&[("STOR AGE".into(), 1)]).is_err());
        assert!(validate_setquota(&[("STORAGE".into(), 1), ("storage".into(), 2)]).is_err());
    }

    #[test]
    fn book_round_trips_and_survives_hostile_text() {
        let mut book = QuotaBook::default();
        book.upsert(QuotaSnapshot {
            account_id: "account-1".into(),
            mailbox: "INBOX".into(),
            quota: parse_quota_response("* QUOTA \"#user/a\\\\b\" (STORAGE 900 1000)").unwrap(),
            fetched_at_unix: 1_700_000_000,
        });
        let back = QuotaBook::deserialize(&book.serialize());
        assert_eq!(back, book);
        assert_eq!(
            back.worst_pressure("account-1"),
            Some(QuotaPressure::Warning)
        );
        assert_eq!(back.worst_pressure("nobody"), None);
        // Hostile store text: skipped, never panics.
        let hostile = "snap\t\\q\tINBOX\troot\t1\nres\tSTORAGE\t1\t2\n\
                       snap\ta\tINBOX\troot\tnotanumber\nres\tSTORAGE\t99999999999999999999999\t2\n\
                       garbage\nres\tBAD NAME\t1\t2\n";
        let parsed = QuotaBook::deserialize(hostile);
        assert!(parsed.snapshots.is_empty());
        // Upsert replaces, never duplicates.
        let mut book2 = book.clone();
        book2.upsert(book.snapshots[0].clone());
        assert_eq!(book2.snapshots.len(), 1);
    }

    #[test]
    fn stale_and_reclaim_bytes() {
        let snap = QuotaSnapshot {
            account_id: "a".into(),
            mailbox: "INBOX".into(),
            quota: parse_quota_response("* QUOTA \"\" (STORAGE 950 1000 MESSAGE 1 10)").unwrap(),
            fetched_at_unix: 1000,
        };
        assert!(!snap.is_stale(2000));
        assert!(snap.is_stale(1000 + QUOTA_STALE_AFTER_SECS + 1));
        assert_eq!(storage_reclaim_bytes(&snap, 90), Some(50 * 1024));
        let no_storage = QuotaSnapshot {
            quota: parse_quota_response("* QUOTA \"\" (MESSAGE 1 10)").unwrap(),
            ..snap
        };
        assert_eq!(storage_reclaim_bytes(&no_storage, 90), None);
    }

    #[test]
    fn hostile_lines_never_panic() {
        let long = format!("* QUOTA \"{}\" (STORAGE 1 2)", "x".repeat(10_000));
        assert!(parse_quota_response(&long).is_none());
        let many = format!(
            "* QUOTA root ({})",
            (0..100)
                .map(|i| format!("R{i} 1 2"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert!(parse_quota_response(&many).is_none());
        for s in ["", "*", "* QUOTA", "* QUOTA (", "* QUOTAROOT", "\u{1f980}"] {
            let _ = parse_quota_response(s);
            let _ = parse_quotaroot_response(s);
        }
    }

    #[test]
    fn proof133_canonical_quota_lines_and_book() {
        for bad in [
            " * QUOTA \"\" (STORAGE 10 512)",
            "* QUOTA \"\" (STORAGE 10 512) ",
            "*  QUOTA \"\" (STORAGE 10 512)",
            "* QUOTA  \"\" (STORAGE 10 512)",
            "* QUOTA \"\"  (STORAGE 10 512)",
            "* QUOTA \"\" ( STORAGE 10 512)",
            "* QUOTA \"\" (STORAGE 10 512 )",
            "* QUOTA \"\" (STORAGE\t10 512)",
            "* QUOTA \"\" (STORAGE\u{a0}10 512)",
            "* QUOTA \"\" (STORAGE +10 512)",
            "* QUOTA \"\" (STORAGE 010 512)",
            "* QUOTA \"\" (STORAGE 10 0512)",
            "* QUOTA \"#user/a\\tb\" (STORAGE 10 512)",
            "* QUOTA \"#user/\u{202e}alice\" (STORAGE 10 512)",
            "* QUOTA #user/\u{200b}alice (STORAGE 10 512)",
            "* QUOTAROOT INBOX  \"#user/alice\"",
            "* QUOTAROOT INBOX \"#user/alice\" ",
        ] {
            assert!(parse_quota_response(bad).is_none(), "{bad:?}");
            assert!(parse_quotaroot_response(bad).is_none(), "{bad:?}");
        }
        // Canonical pins stay valid, including zero and an escaped
        // backslash in a quoted root.
        assert!(parse_quota_response("* QUOTA \"#user/a\\\\b\" (STORAGE 0 512)").is_some());
        // The snapshot book is an exact writer format: header is
        // required, numerics are canonical, and a duplicate
        // resource poisons its snapshot instead of stacking.
        let no_header = "snap\ta\tINBOX\troot\t1000\nres\tSTORAGE\t1\t2\n";
        assert!(QuotaBook::deserialize(no_header).snapshots.is_empty());
        let dup = "crabby-quota\tv1\nsnap\ta\tINBOX\troot\t1000\n\
                   res\tSTORAGE\t1\t2\nres\tstorage\t3\t4\n";
        assert!(QuotaBook::deserialize(dup).snapshots.is_empty());
        let padded = "crabby-quota\tv1\nsnap\ta\tINBOX\troot\t01000\nres\tSTORAGE\t1\t2\n";
        assert!(QuotaBook::deserialize(padded).snapshots.is_empty());
        let good = "crabby-quota\tv1\nsnap\ta\tINBOX\troot\t1000\nres\tSTORAGE\t1\t2\n";
        assert_eq!(QuotaBook::deserialize(good).snapshots.len(), 1);
    }
}
