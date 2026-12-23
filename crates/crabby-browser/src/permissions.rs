//! Browser Leap-9: site-permissions manager.
//!
//! Per-origin decisions for the capabilities a page can ask
//! for -- camera, microphone, location, notifications,
//! clipboard and autoplay -- each Allow / Block / Ask, with
//! per-kind defaults a site inherits until the user decides
//! otherwise, optional expiry on a site decision, and a
//! strict line format the profile layer persists verbatim.
//!
//! Honest scope: this is the decision store plus its
//! settings/agent surfaces. The engine has no WebRTC/media
//! capture, geolocation, notification or clipboard-read API
//! yet (see GAPS.md), so nothing prompts today; when those
//! APIs land they consult [`SitePermissions::verdict`] /
//! [`SitePermissions::prompt_for`] instead of inventing a
//! second store. Decisions recorded here are real user
//! choices and survive relaunch either way.
//!
//! Rules that are enforced here, not left to callers:
//! - Origins are normalized `scheme://host[:port]` for
//!   http/https only (default ports stripped by the URL
//!   parser, userinfo/path/query never stored), so a
//!   decision cannot be planted for `javascript:`, `data:`,
//!   `file:` or a credential-bearing URL.
//! - Sensitive kinds (all but autoplay) require a secure
//!   context: https, or a local host. An Allow for an
//!   insecure origin is refused at write time and an
//!   inherited Allow still verdicts Block there, matching
//!   how browsers treat powerful features.
//! - Expiry is bounded (at most [`MAX_TTL_SECS`]); an
//!   expired decision stops applying and the site falls
//!   back to the default, it does not silently renew.
//! - Parsing is strict: unknown lines, duplicate
//!   (origin, kind) pairs, non-normalized origins, bad
//!   numbers and oversize input are errors, never a
//!   partially-applied store. The profile layer treats a
//!   strict-parse failure as one skipped block, so a
//!   corrupt permissions block cannot take the profile
//!   down with it -- but it also cannot smuggle a grant in.

use crate::url::{is_local_host, parse_absolute};

/// Cap on stored site decisions across all origins/kinds.
pub const MAX_PERMISSION_ENTRIES: usize = 2_000;
/// Longest a single site decision may live: 400 days, the
/// same cap the cookie jar applies to cookie lifetimes.
pub const MAX_TTL_SECS: u64 = 400 * 24 * 60 * 60;
const MAX_SERIALIZED_BYTES: usize = 1024 * 1024;
const HEADER: &str = "crabby-permissions v1";

/// A capability a site can request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionKind {
    Camera,
    Microphone,
    Location,
    Notifications,
    Clipboard,
    Autoplay,
}

impl PermissionKind {
    pub fn all() -> [PermissionKind; 6] {
        [
            PermissionKind::Camera,
            PermissionKind::Microphone,
            PermissionKind::Location,
            PermissionKind::Notifications,
            PermissionKind::Clipboard,
            PermissionKind::Autoplay,
        ]
    }
    /// Stable storage/agent name.
    pub fn name(self) -> &'static str {
        match self {
            PermissionKind::Camera => "camera",
            PermissionKind::Microphone => "microphone",
            PermissionKind::Location => "location",
            PermissionKind::Notifications => "notifications",
            PermissionKind::Clipboard => "clipboard",
            PermissionKind::Autoplay => "autoplay",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::all().into_iter().find(|k| k.name() == name)
    }
    pub fn label(self) -> &'static str {
        match self {
            PermissionKind::Camera => "Camera",
            PermissionKind::Microphone => "Microphone",
            PermissionKind::Location => "Location",
            PermissionKind::Notifications => "Notifications",
            PermissionKind::Clipboard => "Clipboard",
            PermissionKind::Autoplay => "Autoplay",
        }
    }
    /// i18n catalog key for the label.
    pub fn i18n_key(self) -> &'static str {
        match self {
            PermissionKind::Camera => "perm_camera",
            PermissionKind::Microphone => "perm_microphone",
            PermissionKind::Location => "perm_location",
            PermissionKind::Notifications => "perm_notifications",
            PermissionKind::Clipboard => "perm_clipboard",
            PermissionKind::Autoplay => "perm_autoplay",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            PermissionKind::Camera => "Use your camera",
            PermissionKind::Microphone => "Use your microphone",
            PermissionKind::Location => "Know your location",
            PermissionKind::Notifications => "Send you notifications",
            PermissionKind::Clipboard => "Read your clipboard",
            PermissionKind::Autoplay => "Play media automatically",
        }
    }
    /// Powerful features browsers only expose in secure
    /// contexts. Autoplay is the exception.
    pub fn requires_secure_context(self) -> bool {
        !matches!(self, PermissionKind::Autoplay)
    }
    /// Built-in default before the user changes anything:
    /// ask for the powerful features, block autoplay.
    pub fn builtin_default(self) -> Decision {
        match self {
            PermissionKind::Autoplay => Decision::Block,
            _ => Decision::Ask,
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// What the user decided (or the default says).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    Allow,
    Block,
    Ask,
}

impl Decision {
    pub fn all() -> [Decision; 3] {
        [Decision::Allow, Decision::Ask, Decision::Block]
    }
    pub fn name(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Block => "block",
            Decision::Ask => "ask",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::all().into_iter().find(|d| d.name() == name)
    }
    pub fn label(self) -> &'static str {
        match self {
            Decision::Allow => "Allow",
            Decision::Block => "Block",
            Decision::Ask => "Ask",
        }
    }
    pub fn i18n_key(self) -> &'static str {
        match self {
            Decision::Allow => "perm_allow",
            Decision::Block => "perm_block",
            Decision::Ask => "perm_ask",
        }
    }
    /// Cycle order for click-to-change rows.
    pub fn next(self) -> Self {
        match self {
            Decision::Ask => Decision::Allow,
            Decision::Allow => Decision::Block,
            Decision::Block => Decision::Ask,
        }
    }
}

/// Where an effective decision came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionSource {
    /// An unexpired per-site decision.
    Site,
    /// The per-kind default (user-set or built-in).
    Default,
    /// Blocked because the origin is not a secure context
    /// for this kind, whatever the stored decision says.
    InsecureContext,
}

impl DecisionSource {
    pub fn name(self) -> &'static str {
        match self {
            DecisionSource::Site => "site",
            DecisionSource::Default => "default",
            DecisionSource::InsecureContext => "insecure_context",
        }
    }
}

/// The decision that applies to one (origin, kind) right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveDecision {
    pub decision: Decision,
    pub source: DecisionSource,
    /// Expiry of the site decision, when source is Site and
    /// the user set one.
    pub expires_unix: Option<u64>,
}

/// What a capability request should do right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
    /// Ask the user (see [`PermissionPrompt`]).
    Prompt,
}

/// Everything a permission prompt needs to render, built
/// only when the effective decision is Ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPrompt {
    pub origin: String,
    pub kind: PermissionKind,
    /// "example.com wants to use your camera" style line is
    /// the shell's job (i18n); this is the host for it.
    pub host: String,
}

/// One stored per-site decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionEntry {
    pub origin: String,
    pub kind: PermissionKind,
    pub decision: Decision,
    pub set_unix: u64,
    pub expires_unix: Option<u64>,
}

impl PermissionEntry {
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_unix.is_some_and(|e| now >= e)
    }
    /// Short English expiry note for settings rows
    /// ("never expires", "expired", "expires in 12d").
    pub fn expiry_label(&self, now: u64) -> String {
        match self.expires_unix {
            None => "never expires".to_string(),
            Some(e) if now >= e => "expired".to_string(),
            Some(e) => {
                let secs = e - now;
                if secs >= 86_400 {
                    format!("expires in {}d", secs / 86_400)
                } else if secs >= 3_600 {
                    format!("expires in {}h", secs / 3_600)
                } else {
                    "expires soon".to_string()
                }
            }
        }
    }
}

/// Settings-UI row for one kind's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultRow {
    pub kind: PermissionKind,
    pub decision: Decision,
    /// True when the user changed it from the built-in.
    pub customized: bool,
}

/// Settings-UI row for one stored site decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRow {
    pub origin: String,
    pub kind: PermissionKind,
    pub decision: Decision,
    pub expires_unix: Option<u64>,
    pub expired: bool,
}

/// Normalized origin key for a URL or bare origin, or
/// `None` when the input cannot carry site permissions
/// (non-http(s), hostless, unparseable). Path, query,
/// fragment and userinfo never survive into the key.
pub fn origin_key(input: &str) -> Option<String> {
    // No trim/repair: a spelling that needs whitespace,
    // control, bidi/zero-width format characters or a
    // backslash to read as an origin is refused, matching
    // the planner's canonical_origin. Another consumer may
    // read such a spelling as a different origin, and a
    // grant must never be reachable through it.
    if input.is_empty()
        || input.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c == '\\'
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
    {
        return None;
    }
    let parsed = parse_absolute(input)?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") || parsed.host.is_empty() {
        return None;
    }
    Some(parsed.origin())
}

/// True when `origin` (already normalized) is a secure
/// context: https anywhere, http only on a local host.
pub fn is_secure_origin(origin: &str) -> bool {
    // Exact normalized origins only: a path, credentials,
    // padding or a default port means the caller is not
    // holding an origin key, and guessing is how a grant
    // widens. Fail closed instead.
    if origin_key(origin).as_deref() != Some(origin) {
        return false;
    }
    match parse_absolute(origin) {
        Some(p) => p.scheme == "https" || is_local_host(&p.host),
        None => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitePermissions {
    defaults: [Decision; 6],
    entries: Vec<PermissionEntry>,
}

impl Default for SitePermissions {
    fn default() -> Self {
        let mut defaults = [Decision::Ask; 6];
        for kind in PermissionKind::all() {
            defaults[kind.index()] = kind.builtin_default();
        }
        Self {
            defaults,
            entries: Vec::new(),
        }
    }
}

impl SitePermissions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Nothing stored and every default still built-in:
    /// the profile layer can skip writing the block.
    pub fn is_pristine(&self) -> bool {
        self.entries.is_empty()
            && PermissionKind::all()
                .iter()
                .all(|k| self.defaults[k.index()] == k.builtin_default())
    }

    pub fn entries(&self) -> &[PermissionEntry] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Distinct origins with at least one stored decision.
    pub fn origin_count(&self) -> usize {
        let mut origins: Vec<&str> = self.entries.iter().map(|e| e.origin.as_str()).collect();
        origins.sort_unstable();
        origins.dedup();
        origins.len()
    }

    pub fn default_for(&self, kind: PermissionKind) -> Decision {
        self.defaults[kind.index()]
    }

    pub fn set_default(&mut self, kind: PermissionKind, decision: Decision) {
        self.defaults[kind.index()] = decision;
    }

    /// Record a per-site decision. `input` may be a full
    /// URL or a bare origin. `ttl_secs` bounds how long it
    /// lives (clamped to [`MAX_TTL_SECS`]; zero is refused
    /// rather than stored already-expired). Returns false
    /// -- storing nothing -- for a non-http(s) origin, an
    /// Allow of a secure-context kind on an insecure
    /// origin, or a zero TTL. Re-deciding the same
    /// (origin, kind) replaces the old entry. At the cap,
    /// expired entries go first, then the oldest decision.
    pub fn set(
        &mut self,
        input: &str,
        kind: PermissionKind,
        decision: Decision,
        now: u64,
        ttl_secs: Option<u64>,
    ) -> bool {
        let Some(origin) = origin_key(input) else {
            return false;
        };
        if decision == Decision::Allow
            && kind.requires_secure_context()
            && !is_secure_origin(&origin)
        {
            return false;
        }
        let expires_unix = match ttl_secs {
            None => None,
            Some(0) => return false,
            Some(ttl) => {
                let expires = now.saturating_add(ttl.min(MAX_TTL_SECS));
                if expires <= now {
                    return false;
                }
                Some(expires)
            }
        };
        self.entries
            .retain(|e| !(e.origin == origin && e.kind == kind));
        if self.entries.len() >= MAX_PERMISSION_ENTRIES {
            self.prune_expired(now);
        }
        while self.entries.len() >= MAX_PERMISSION_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.set_unix)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.entries.remove(oldest);
        }
        self.entries.push(PermissionEntry {
            origin,
            kind,
            decision,
            set_unix: now,
            expires_unix,
        });
        true
    }

    /// The stored entry for (origin, kind), expired or not.
    pub fn entry(&self, input: &str, kind: PermissionKind) -> Option<&PermissionEntry> {
        let origin = origin_key(input)?;
        self.entries
            .iter()
            .find(|e| e.origin == origin && e.kind == kind)
    }

    /// Effective decision for a URL/origin: unexpired site
    /// decision first, else the kind default, with the
    /// secure-context rule overriding an Allow. `None`
    /// when the input cannot carry permissions at all.
    pub fn effective(
        &self,
        input: &str,
        kind: PermissionKind,
        now: u64,
    ) -> Option<EffectiveDecision> {
        let origin = origin_key(input)?;
        let (decision, source, expires_unix) = match self
            .entries
            .iter()
            .find(|e| e.origin == origin && e.kind == kind && !e.is_expired(now))
        {
            Some(e) => (e.decision, DecisionSource::Site, e.expires_unix),
            None => (self.default_for(kind), DecisionSource::Default, None),
        };
        if decision == Decision::Allow
            && kind.requires_secure_context()
            && !is_secure_origin(&origin)
        {
            return Some(EffectiveDecision {
                decision: Decision::Block,
                source: DecisionSource::InsecureContext,
                expires_unix: None,
            });
        }
        Some(EffectiveDecision {
            decision,
            source,
            expires_unix,
        })
    }

    /// What a request from this origin should do now.
    /// Origins that cannot carry permissions verdict Block.
    pub fn verdict(&self, input: &str, kind: PermissionKind, now: u64) -> Verdict {
        match self.effective(input, kind, now).map(|e| e.decision) {
            Some(Decision::Allow) => Verdict::Allow,
            Some(Decision::Ask) => Verdict::Prompt,
            _ => Verdict::Block,
        }
    }

    /// Prompt model when the verdict is Prompt, else None.
    pub fn prompt_for(
        &self,
        input: &str,
        kind: PermissionKind,
        now: u64,
    ) -> Option<PermissionPrompt> {
        if self.verdict(input, kind, now) != Verdict::Prompt {
            return None;
        }
        let origin = origin_key(input)?;
        let host = parse_absolute(&origin)
            .map(|p| p.host_label().to_string())
            .unwrap_or_default();
        Some(PermissionPrompt { origin, kind, host })
    }

    /// Forget one (origin, kind) decision; the site falls
    /// back to the default. True when something went.
    pub fn reset(&mut self, input: &str, kind: PermissionKind) -> bool {
        let Some(origin) = origin_key(input) else {
            return false;
        };
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.origin == origin && e.kind == kind));
        self.entries.len() != before
    }

    /// Forget every decision for one origin.
    pub fn reset_origin(&mut self, input: &str) -> usize {
        let Some(origin) = origin_key(input) else {
            return 0;
        };
        let before = self.entries.len();
        self.entries.retain(|e| e.origin != origin);
        before - self.entries.len()
    }

    /// Forget every site decision (defaults stay).
    pub fn clear_sites(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Drop expired decisions; returns how many went.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.is_expired(now));
        before - self.entries.len()
    }

    /// Defaults section of the settings page, kind order.
    pub fn default_rows(&self) -> Vec<DefaultRow> {
        PermissionKind::all()
            .into_iter()
            .map(|kind| DefaultRow {
                kind,
                decision: self.default_for(kind),
                customized: self.default_for(kind) != kind.builtin_default(),
            })
            .collect()
    }

    /// Site section of the settings page: token-AND search
    /// over origin/kind/decision names, sorted by origin
    /// then kind. Expired rows are included and flagged so
    /// the user can see (and reset) what lapsed.
    pub fn site_rows(&self, query: &str, now: u64) -> Vec<SiteRow> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        let mut rows: Vec<SiteRow> = self
            .entries
            .iter()
            .filter(|e| {
                let hay = format!("{} {} {}", e.origin, e.kind.name(), e.decision.name())
                    .to_ascii_lowercase();
                tokens.iter().all(|t| hay.contains(t.as_str()))
            })
            .map(|e| SiteRow {
                origin: e.origin.clone(),
                kind: e.kind,
                decision: e.decision,
                expires_unix: e.expires_unix,
                expired: e.is_expired(now),
            })
            .collect();
        rows.sort_by(|a, b| a.origin.cmp(&b.origin).then(a.kind.cmp(&b.kind)));
        rows
    }

    /// Strict line format:
    /// `crabby-permissions v1`, then
    /// `default<TAB>kind<TAB>decision` for customized
    /// defaults only, then
    /// `site<TAB>origin<TAB>kind<TAB>decision<TAB>set<TAB>expires|-`.
    /// Entries serialize sorted by (origin, kind) so the
    /// profile file is diff-stable.
    pub fn serialize(&self) -> String {
        let mut out = String::from(HEADER);
        out.push('\n');
        for kind in PermissionKind::all() {
            let decision = self.default_for(kind);
            if decision != kind.builtin_default() {
                out.push_str(&format!("default\t{}\t{}\n", kind.name(), decision.name()));
            }
        }
        let mut entries: Vec<&PermissionEntry> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.origin.cmp(&b.origin).then(a.kind.cmp(&b.kind)));
        for e in entries {
            out.push_str(&format!(
                "site\t{}\t{}\t{}\t{}\t{}\n",
                e.origin,
                e.kind.name(),
                e.decision.name(),
                e.set_unix,
                e.expires_unix
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ));
        }
        out
    }

    /// Strict parse: any deviation is an error and nothing
    /// is applied. See the module docs for what is refused.
    pub fn try_deserialize(text: &str) -> Result<SitePermissions, String> {
        if text.len() > MAX_SERIALIZED_BYTES {
            return Err("permissions block exceeds size bound".into());
        }
        // Exact writer grammar: LF-terminated lines only.
        // CRLF, a missing final LF, reordered/interleaved
        // sections, a written-out builtin default, unsorted
        // site lines or non-canonical numbers are all
        // spellings serialize() never emits; refusing them
        // keeps a hand-planted block from being read more
        // leniently here than anywhere else.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("permissions block is not LF-terminated".into());
        }
        let mut lines = text.lines();
        match lines.next() {
            Some(HEADER) => {}
            _ => return Err("permissions block header missing".into()),
        }
        let mut store = SitePermissions::new();
        let mut seen_defaults: Vec<PermissionKind> = Vec::new();
        let mut seen_site = false;
        let mut last_site: Option<(String, PermissionKind)> = None;
        for line in lines {
            if line.is_empty() {
                return Err("blank line in permissions block".into());
            }
            if line.chars().any(|c| c.is_control() && c != '\t') {
                return Err("control character in permissions block".into());
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["default", kind, decision] => {
                    if seen_site {
                        return Err("default line after site lines".into());
                    }
                    let kind = PermissionKind::from_name(kind)
                        .ok_or_else(|| format!("unknown permission kind: {kind}"))?;
                    let decision = Decision::from_name(decision)
                        .ok_or_else(|| format!("unknown decision: {decision}"))?;
                    if decision == kind.builtin_default() {
                        return Err(format!("builtin default written for {}", kind.name()));
                    }
                    if seen_defaults.last().is_some_and(|last| *last >= kind) {
                        return Err(format!("default lines out of order at {}", kind.name()));
                    }
                    seen_defaults.push(kind);
                    store.set_default(kind, decision);
                }
                ["site", origin, kind, decision, set, expires] => {
                    seen_site = true;
                    let kind = PermissionKind::from_name(kind)
                        .ok_or_else(|| format!("unknown permission kind: {kind}"))?;
                    let decision = Decision::from_name(decision)
                        .ok_or_else(|| format!("unknown decision: {decision}"))?;
                    // The stored origin must already be the
                    // normalized key: a path, userinfo or
                    // default port here means the file was
                    // hand-edited or planted, and guessing
                    // which origin it meant could widen a
                    // grant. Refuse instead.
                    if origin_key(origin).as_deref() != Some(*origin) {
                        return Err(format!("non-normalized origin: {origin}"));
                    }
                    if decision == Decision::Allow
                        && kind.requires_secure_context()
                        && !is_secure_origin(origin)
                    {
                        return Err(format!(
                            "allow for {} on insecure origin {origin}",
                            kind.name()
                        ));
                    }
                    let canonical = |s: &str| {
                        !s.is_empty()
                            && s.bytes().all(|b| b.is_ascii_digit())
                            && (s.len() == 1 || !s.starts_with('0'))
                    };
                    if !canonical(set) || (*expires != "-" && !canonical(expires)) {
                        return Err("non-canonical number in permissions block".into());
                    }
                    if last_site
                        .as_ref()
                        .is_some_and(|(o, k)| (o.as_str(), *k) >= (*origin, kind))
                    {
                        return Err("site lines out of order".into());
                    }
                    last_site = Some(((*origin).to_string(), kind));
                    let set_unix: u64 = set.parse().map_err(|_| format!("bad set time: {set}"))?;
                    let expires_unix = if *expires == "-" {
                        None
                    } else {
                        let e: u64 = expires
                            .parse()
                            .map_err(|_| format!("bad expiry: {expires}"))?;
                        if e <= set_unix || e - set_unix > MAX_TTL_SECS {
                            return Err("expiry outside allowed window".into());
                        }
                        Some(e)
                    };
                    if store
                        .entries
                        .iter()
                        .any(|e| e.origin == *origin && e.kind == kind)
                    {
                        return Err(format!("duplicate decision for {origin} {}", kind.name()));
                    }
                    if store.entries.len() >= MAX_PERMISSION_ENTRIES {
                        return Err("too many permission entries".into());
                    }
                    store.entries.push(PermissionEntry {
                        origin: (*origin).to_string(),
                        kind,
                        decision,
                        set_unix,
                        expires_unix,
                    });
                }
                _ => return Err(format!("unknown permissions line: {line}")),
            }
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    #[test]
    fn origin_key_normalizes_and_refuses() {
        assert_eq!(
            origin_key("https://Example.COM:443/path?q=1#frag").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            origin_key("http://user:pass@example.com:8080/x").as_deref(),
            Some("http://example.com:8080")
        );
        assert_eq!(
            origin_key("https://[::1]:8443/x").as_deref(),
            Some("https://[::1]:8443")
        );
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "crabby://settings",
            "example.com",
            "",
            "https://",
        ] {
            assert_eq!(origin_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn defaults_inherited_until_site_decides() {
        let mut store = SitePermissions::new();
        let eff = store
            .effective("https://example.com/page", PermissionKind::Camera, NOW)
            .unwrap();
        assert_eq!(eff.decision, Decision::Ask);
        assert_eq!(eff.source, DecisionSource::Default);
        assert_eq!(
            store.verdict("https://example.com", PermissionKind::Autoplay, NOW),
            Verdict::Block
        );
        assert!(store.set(
            "https://example.com/page",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        let eff = store
            .effective("https://example.com/other", PermissionKind::Camera, NOW)
            .unwrap();
        assert_eq!(eff.decision, Decision::Allow);
        assert_eq!(eff.source, DecisionSource::Site);
        // Other kinds and other origins still inherit.
        assert_eq!(
            store
                .effective("https://example.com", PermissionKind::Microphone, NOW)
                .unwrap()
                .decision,
            Decision::Ask
        );
        assert_eq!(
            store
                .effective("https://other.example", PermissionKind::Camera, NOW)
                .unwrap()
                .source,
            DecisionSource::Default
        );
        // Changing the default does not move a decided site.
        store.set_default(PermissionKind::Camera, Decision::Block);
        assert_eq!(
            store
                .effective("https://example.com", PermissionKind::Camera, NOW)
                .unwrap()
                .decision,
            Decision::Allow
        );
        assert_eq!(
            store
                .effective("https://other.example", PermissionKind::Camera, NOW)
                .unwrap()
                .decision,
            Decision::Block
        );
    }

    #[test]
    fn insecure_origins_cannot_hold_allow() {
        let mut store = SitePermissions::new();
        // Write-time refusal for powerful kinds on http.
        assert!(!store.set(
            "http://example.com",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(store.is_empty());
        // Block/Ask on http are fine, autoplay Allow is fine.
        assert!(store.set(
            "http://example.com",
            PermissionKind::Camera,
            Decision::Block,
            NOW,
            None
        ));
        assert!(store.set(
            "http://example.com",
            PermissionKind::Autoplay,
            Decision::Allow,
            NOW,
            None
        ));
        // Local http is a secure context.
        assert!(store.set(
            "http://localhost:3000",
            PermissionKind::Microphone,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(is_secure_origin("http://127.0.0.1:8080"));
        assert!(!is_secure_origin("http://example.com"));
        // Even an inherited Allow verdicts Block insecurely.
        store.set_default(PermissionKind::Location, Decision::Allow);
        let eff = store
            .effective("http://example.com", PermissionKind::Location, NOW)
            .unwrap();
        assert_eq!(eff.decision, Decision::Block);
        assert_eq!(eff.source, DecisionSource::InsecureContext);
        assert_eq!(
            store.verdict("http://example.com", PermissionKind::Location, NOW),
            Verdict::Block
        );
        assert_eq!(
            store.verdict("https://example.com", PermissionKind::Location, NOW),
            Verdict::Allow
        );
    }

    #[test]
    fn expiry_falls_back_to_default() {
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://example.com",
            PermissionKind::Notifications,
            Decision::Allow,
            NOW,
            Some(3600)
        ));
        assert_eq!(
            store.verdict(
                "https://example.com",
                PermissionKind::Notifications,
                NOW + 3599
            ),
            Verdict::Allow
        );
        // At the expiry instant the decision has lapsed.
        let eff = store
            .effective(
                "https://example.com",
                PermissionKind::Notifications,
                NOW + 3600,
            )
            .unwrap();
        assert_eq!(eff.decision, Decision::Ask);
        assert_eq!(eff.source, DecisionSource::Default);
        // The row is still visible, flagged expired, and
        // pruning removes exactly it.
        let rows = store.site_rows("", NOW + 3600);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].expired);
        assert_eq!(store.prune_expired(NOW + 3600), 1);
        assert!(store.is_empty());
        // Zero TTL refused; over-long TTL clamped to the cap.
        assert!(!store.set(
            "https://example.com",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            Some(0)
        ));
        assert!(store.set(
            "https://example.com",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            Some(u64::MAX)
        ));
        assert_eq!(
            store
                .entry("https://example.com", PermissionKind::Camera)
                .unwrap()
                .expires_unix,
            Some(NOW + MAX_TTL_SECS)
        );
    }

    #[test]
    fn reset_paths() {
        let mut store = SitePermissions::new();
        for kind in PermissionKind::all() {
            assert!(store.set("https://a.example", kind, Decision::Block, NOW, None));
        }
        assert!(store.set(
            "https://b.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        assert_eq!(store.origin_count(), 2);
        assert!(store.reset("https://a.example/x", PermissionKind::Camera));
        assert!(!store.reset("https://a.example", PermissionKind::Camera));
        assert_eq!(store.reset_origin("https://a.example"), 5);
        assert_eq!(store.reset_origin("not a url"), 0);
        assert_eq!(store.len(), 1);
        assert_eq!(store.clear_sites(), 1);
        assert!(store.is_pristine());
    }

    #[test]
    fn redeciding_replaces_not_duplicates() {
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://example.com",
            PermissionKind::Clipboard,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(store.set(
            "https://example.com",
            PermissionKind::Clipboard,
            Decision::Block,
            NOW + 10,
            Some(60)
        ));
        assert_eq!(store.len(), 1);
        let entry = store
            .entry("https://example.com", PermissionKind::Clipboard)
            .unwrap();
        assert_eq!(entry.decision, Decision::Block);
        assert_eq!(entry.set_unix, NOW + 10);
        assert_eq!(entry.expires_unix, Some(NOW + 70));
    }

    #[test]
    fn prompt_only_when_ask() {
        let mut store = SitePermissions::new();
        let prompt = store
            .prompt_for("https://meet.example/room", PermissionKind::Camera, NOW)
            .unwrap();
        assert_eq!(prompt.origin, "https://meet.example");
        assert_eq!(prompt.host, "meet.example");
        assert!(store.set(
            "https://meet.example",
            PermissionKind::Camera,
            Decision::Block,
            NOW,
            None
        ));
        assert!(store
            .prompt_for("https://meet.example", PermissionKind::Camera, NOW)
            .is_none());
        assert!(store
            .prompt_for("file:///tmp/x", PermissionKind::Camera, NOW)
            .is_none());
        assert_eq!(
            store.verdict("file:///tmp/x", PermissionKind::Camera, NOW),
            Verdict::Block
        );
    }

    #[test]
    fn site_rows_search_and_sort() {
        let mut store = SitePermissions::new();
        assert!(store.set(
            "https://b.example",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            None
        ));
        assert!(store.set(
            "https://a.example",
            PermissionKind::Microphone,
            Decision::Block,
            NOW,
            None
        ));
        assert!(store.set(
            "https://a.example",
            PermissionKind::Camera,
            Decision::Ask,
            NOW,
            None
        ));
        let rows = store.site_rows("", NOW);
        assert_eq!(
            rows.iter()
                .map(|r| (r.origin.as_str(), r.kind))
                .collect::<Vec<_>>(),
            vec![
                ("https://a.example", PermissionKind::Camera),
                ("https://a.example", PermissionKind::Microphone),
                ("https://b.example", PermissionKind::Camera),
            ]
        );
        assert_eq!(store.site_rows("a.example camera", NOW).len(), 1);
        assert_eq!(store.site_rows("block", NOW).len(), 1);
        assert_eq!(store.site_rows("zzz", NOW).len(), 0);
        let defaults = store.default_rows();
        assert_eq!(defaults.len(), 6);
        assert!(defaults.iter().all(|r| !r.customized));
        store.set_default(PermissionKind::Autoplay, Decision::Ask);
        assert!(store.default_rows()[5].customized);
        assert!(!store.is_pristine());
    }

    #[test]
    fn serialize_round_trip() {
        let mut store = SitePermissions::new();
        store.set_default(PermissionKind::Autoplay, Decision::Ask);
        store.set_default(PermissionKind::Notifications, Decision::Block);
        assert!(store.set(
            "https://meet.example:8443",
            PermissionKind::Camera,
            Decision::Allow,
            NOW,
            Some(86_400)
        ));
        assert!(store.set(
            "http://news.example",
            PermissionKind::Autoplay,
            Decision::Block,
            NOW + 5,
            None
        ));
        let text = store.serialize();
        assert!(text.starts_with("crabby-permissions v1\n"));
        // Only customized defaults are written.
        assert!(text.contains("default\tautoplay\task\n"));
        assert!(!text.contains("default\tcamera"));
        let back = SitePermissions::try_deserialize(&text).unwrap();
        // Entries come back in serialized (sorted) order.
        assert_eq!(back.len(), store.len());
        assert_eq!(back.default_rows(), store.default_rows());
        assert_eq!(back.serialize(), text);
        // Pristine store is just the header.
        assert_eq!(
            SitePermissions::new().serialize(),
            "crabby-permissions v1\n"
        );
        assert!(SitePermissions::try_deserialize("crabby-permissions v1\n")
            .unwrap()
            .is_pristine());
    }

    #[test]
    fn strict_parse_refuses_hostile_blocks() {
        let good_site = "site\thttps://example.com\tcamera\tallow\t1700000000\t-\n";
        for bad in [
            "",
            "garbage\n",
            "crabby-permissions v2\n",
            "crabby-permissions v1\n\n",
            "crabby-permissions v1\nunknown\tline\n",
            "crabby-permissions v1\ndefault\tcamera\tsometimes\n",
            "crabby-permissions v1\ndefault\twebcam\tallow\n",
            "crabby-permissions v1\ndefault\tcamera\tallow\ndefault\tcamera\tblock\n",
            // Non-normalized origins: path, userinfo, default
            // port, uppercase host, non-http scheme.
            "crabby-permissions v1\nsite\thttps://example.com/path\tcamera\tallow\t1\t-\n",
            "crabby-permissions v1\nsite\thttps://user@example.com\tcamera\tallow\t1\t-\n",
            "crabby-permissions v1\nsite\thttps://example.com:443\tcamera\tallow\t1\t-\n",
            "crabby-permissions v1\nsite\thttps://EXAMPLE.com\tcamera\tallow\t1\t-\n",
            "crabby-permissions v1\nsite\tfile:///etc\tcamera\tallow\t1\t-\n",
            // Allow planted for an insecure origin.
            "crabby-permissions v1\nsite\thttp://example.com\tcamera\tallow\t1\t-\n",
            // Bad numbers and expiry windows.
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\tsoon\t-\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t100\t100\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t100\t99\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t0\t99999999999\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t-5\t-\n",
            // Extra/missing fields, control characters.
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t1\t-\textra\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t1\n",
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t1\t-\u{7}\n",
        ] {
            assert!(SitePermissions::try_deserialize(bad).is_err(), "{bad:?}");
        }
        // Duplicate (origin, kind) refused even if identical.
        let dup = format!("crabby-permissions v1\n{good_site}{good_site}");
        assert!(SitePermissions::try_deserialize(&dup).is_err());
        // The good line alone parses.
        let ok = SitePermissions::try_deserialize(&format!("crabby-permissions v1\n{good_site}"))
            .unwrap();
        assert_eq!(ok.len(), 1);
        // Oversize refused before line parsing.
        let big = format!(
            "crabby-permissions v1\n{}",
            "x".repeat(MAX_SERIALIZED_BYTES)
        );
        assert!(SitePermissions::try_deserialize(&big).is_err());
    }

    #[test]
    fn cap_evicts_expired_then_oldest() {
        let mut store = SitePermissions::new();
        for i in 0..MAX_PERMISSION_ENTRIES {
            assert!(store.set(
                &format!("https://s{i}.example"),
                PermissionKind::Camera,
                Decision::Block,
                NOW + i as u64,
                None
            ));
        }
        assert_eq!(store.len(), MAX_PERMISSION_ENTRIES);
        // One more: the oldest decision is evicted.
        assert!(store.set(
            "https://new.example",
            PermissionKind::Camera,
            Decision::Block,
            NOW + 99_999,
            None
        ));
        assert_eq!(store.len(), MAX_PERMISSION_ENTRIES);
        assert!(store
            .entry("https://s0.example", PermissionKind::Camera)
            .is_none());
        assert!(store
            .entry("https://new.example", PermissionKind::Camera)
            .is_some());
    }

    #[test]
    fn names_labels_and_cycle() {
        for kind in PermissionKind::all() {
            assert_eq!(PermissionKind::from_name(kind.name()), Some(kind));
            assert!(!kind.label().is_empty());
            assert!(!kind.description().is_empty());
            assert!(kind.i18n_key().starts_with("perm_"));
        }
        assert_eq!(PermissionKind::from_name("webcam"), None);
        for decision in Decision::all() {
            assert_eq!(Decision::from_name(decision.name()), Some(decision));
        }
        assert_eq!(Decision::Ask.next(), Decision::Allow);
        assert_eq!(Decision::Allow.next(), Decision::Block);
        assert_eq!(Decision::Block.next(), Decision::Ask);
        assert_eq!(DecisionSource::Site.name(), "site");
    }

    #[test]
    fn expiry_labels() {
        let entry = |expires| PermissionEntry {
            origin: "https://example.com".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Allow,
            set_unix: NOW,
            expires_unix: expires,
        };
        assert_eq!(entry(None).expiry_label(NOW), "never expires");
        assert_eq!(entry(Some(NOW)).expiry_label(NOW), "expired");
        assert_eq!(
            entry(Some(NOW + 3 * 86_400)).expiry_label(NOW),
            "expires in 3d"
        );
        assert_eq!(
            entry(Some(NOW + 5 * 3_600)).expiry_label(NOW),
            "expires in 5h"
        );
        assert_eq!(entry(Some(NOW + 60)).expiry_label(NOW), "expires soon");
    }

    #[test]
    fn chief0100_origin_spelling_and_secure_exactness() {
        for bad in [
            " https://example.com",
            "https://example.com ",
            "\u{a0}https://example.com",
            "https://example.com/a b",
            "https://example.com\\@evil.example",
            "https://exa\u{200b}mple.com",
            "https://example.com/\u{202e}",
            "https://example.com/\u{7}",
        ] {
            assert_eq!(origin_key(bad), None, "{bad:?}");
        }
        assert!(is_secure_origin("https://example.com"));
        assert!(is_secure_origin("http://localhost:3000"));
        for bad in [
            "https://example.com/path",
            "https://user@example.com",
            " https://example.com",
            "https://EXAMPLE.com",
            "https://example.com:443",
        ] {
            assert!(!is_secure_origin(bad), "{bad:?}");
        }
        let mut store = SitePermissions::new();
        assert!(!store.set(
            "https://example.com",
            PermissionKind::Camera,
            Decision::Allow,
            u64::MAX,
            Some(60)
        ));
        assert!(store.is_empty());
    }

    #[test]
    fn chief0100_deserialize_exact_writer_grammar() {
        let site = "site\thttps://example.com\tcamera\tallow\t1700000000\t-\n";
        for bad in [
            "crabby-permissions v1".to_string(),
            format!("crabby-permissions v1\n{}", site.trim_end()),
            "crabby-permissions v1\r\n".to_string(),
            format!("crabby-permissions v1\r\n{site}"),
            "crabby-permissions v1\ndefault\tcamera\task\n".to_string(),
            "crabby-permissions v1\ndefault\tautoplay\tblock\n".to_string(),
            "crabby-permissions v1\ndefault\tautoplay\task\ndefault\tcamera\tblock\n"
                .to_string(),
            format!("crabby-permissions v1\n{site}default\tcamera\tblock\n"),
            "crabby-permissions v1\nsite\thttps://b.example\tcamera\tblock\t1\t-\nsite\thttps://a.example\tcamera\tblock\t1\t-\n".to_string(),
            "crabby-permissions v1\nsite\thttps://a.example\tmicrophone\tblock\t1\t-\nsite\thttps://a.example\tcamera\tblock\t1\t-\n".to_string(),
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t+1700000000\t-\n".to_string(),
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t01700000000\t-\n".to_string(),
            "crabby-permissions v1\nsite\thttps://example.com\tcamera\tallow\t1700000000\t01700001000\n".to_string(),
        ] {
            assert!(SitePermissions::try_deserialize(&bad).is_err(), "{bad:?}");
        }
        let good = format!("crabby-permissions v1\ndefault\tcamera\tblock\n{site}");
        let store = SitePermissions::try_deserialize(&good).unwrap();
        assert_eq!(store.serialize(), good);
    }
}
