//! OpenSSH client-config parsing, resolution and connection
//! planning (Leap-9).
//!
//! A terminal that offers "connect to host…" favourites ends
//! up re-implementing `~/.ssh/config` badly: `Host` blocks
//! with glob patterns and negation, `Match` criteria,
//! first-obtained-value-wins (the opposite of most config
//! formats), cumulative options (`IdentityFile`, forwards),
//! `%h`/`%r` token expansion, and `ProxyJump` chains. This
//! module is the pure model of that file so the UI can list
//! hosts, preview what a connection *would* do, and warn
//! about the dangerous lines before anything dials out.
//!
//! Safety posture, in line with the rest of the crate:
//!
//! - Nothing here connects, spawns, or reads the filesystem.
//!   `Include` directives are recorded, never followed;
//!   `Match exec` criteria are never executed (the block is
//!   treated as non-matching and flagged — fail closed);
//!   `ProxyCommand` / `LocalCommand` values are surfaced as
//!   risks and are *never* placed in a planned argv.
//! - Bounded everything: input bytes, lines, blocks,
//!   options, patterns, identity files, forwards and jump
//!   hops. A hostile or accidental megabyte config is a
//!   parse report, not a hang.
//! - The audit names the classic footguns a pasted config
//!   snippet smuggles in: `StrictHostKeyChecking no`,
//!   `UserKnownHostsFile /dev/null`, `ForwardAgent yes` on a
//!   wildcard host, world-bound local forwards, and command
//!   execution hooks.
//!
//! Honest limits: `Match canonical`/`final` two-pass
//! canonicalisation is modelled as "matches, with a note"
//! rather than actually canonicalising; certificate options
//! are carried as data, not validated; token expansion
//! covers the documented `ssh_config(5)` set that does not
//! need host state we do not have (`%i` uid, `%C` hash and
//! `%k` host-key alias are flagged, left literal).

use std::collections::BTreeMap;

/// Largest config text accepted.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Most lines examined.
pub const MAX_LINES: usize = 8192;
/// Most `Host`/`Match`/global blocks.
pub const MAX_BLOCKS: usize = 512;
/// Most options retained per block.
pub const MAX_OPTIONS_PER_BLOCK: usize = 256;
/// Most patterns on one `Host` line.
pub const MAX_PATTERNS: usize = 64;
/// Most cumulative identity files kept for one host.
pub const MAX_IDENTITY_FILES: usize = 16;
/// Most forwards (all kinds) kept for one host.
pub const MAX_FORWARDS: usize = 64;
/// Longest `ProxyJump` chain resolved.
pub const MAX_JUMP_HOPS: usize = 8;
/// Longest single option value retained.
pub const MAX_VALUE_CHARS: usize = 2048;

/// One `keyword value` line. Keyword is lower-cased; the
/// value is unquoted if it was double-quoted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshOption {
    pub keyword: String,
    pub value: String,
    pub line: usize,
}

/// What opens a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockKind {
    /// Options before the first `Host`/`Match` (apply always,
    /// and — first-value-wins — therefore override later
    /// blocks, which surprises everyone exactly once).
    Global,
    /// `Host` with its pattern list (globs, `!` negation).
    Host(Vec<String>),
    /// `Match` with raw criterion tokens (`user bob`,
    /// `host *.example.com`, `all`, …).
    Match(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub kind: BlockKind,
    pub options: Vec<SshOption>,
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshConfig {
    pub blocks: Vec<Block>,
    /// `Include` arguments, recorded but never followed.
    pub includes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseIssue {
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseReport {
    pub config: SshConfig,
    pub errors: Vec<ParseIssue>,
    pub warnings: Vec<ParseIssue>,
}

/// Keywords this module understands well enough to model or
/// at least carry. Anything else is kept in `extras` on
/// resolution but warned about at parse time, because a
/// typo'd keyword in ssh_config is silently ignored by ssh
/// for `Host` blocks yet fatal in some positions — the user
/// deserves to see it either way.
const KNOWN_KEYWORDS: &[&str] = &[
    "hostname",
    "user",
    "port",
    "identityfile",
    "certificatefile",
    "proxyjump",
    "proxycommand",
    "localforward",
    "remoteforward",
    "dynamicforward",
    "stricthostkeychecking",
    "userknownhostsfile",
    "globalknownhostsfile",
    "forwardagent",
    "forwardx11",
    "forwardx11trusted",
    "serveraliveinterval",
    "serveralivecountmax",
    "connecttimeout",
    "connectionattempts",
    "compression",
    "requesttty",
    "remotecommand",
    "localcommand",
    "permitlocalcommand",
    "identitiesonly",
    "batchmode",
    "checkhostip",
    "hashknownhosts",
    "visualhostkey",
    "updatehostkeys",
    "addkeystoagent",
    "controlmaster",
    "controlpath",
    "controlpersist",
    "sendenv",
    "setenv",
    "preferredauthentications",
    "pubkeyauthentication",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "gssapiauthentication",
    "hostbasedauthentication",
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "casignaturealgorithms",
    "canonicalizehostname",
    "canonicaldomains",
    "canonicalizefallbacklocal",
    "canonicalizemaxcnames",
    "canonicalizepermittedcnames",
    "hostkeyalias",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
    "fingerprinthash",
    "loglevel",
    "syslogfacility",
    "escapechar",
    "exitonforwardfailure",
    "gatewayports",
    "permitremoteopen",
    "clearallforwardings",
    "tunnel",
    "tunneldevice",
    "verifyhostkeydns",
    "ipqos",
    "addressfamily",
    "bindaddress",
    "bindinterface",
    "protocol",
    "useprivilegedport",
    "fallbackuptorlogin",
    "rhostsrsaauthentication",
    "rsaauthentication",
    "identityagent",
    "forwardx11timeout",
    "sessiontype",
    "stdinnull",
    "forkafterauthentication",
    "connectionsharing",
    "numberofpasswordprompts",
    "obscurekeystroketiming",
    "channelttimeout",
    "enableescapecommandline",
    "requiredrsasize",
    "tag",
    "ignoredunknown",
];

/// Cumulative keywords: every matching occurrence appends
/// instead of first-value-wins.
const CUMULATIVE: &[&str] = &[
    "identityfile",
    "certificatefile",
    "localforward",
    "remoteforward",
    "dynamicforward",
    "sendenv",
    "setenv",
];

fn is_known(keyword: &str) -> bool {
    KNOWN_KEYWORDS.contains(&keyword)
}

fn is_cumulative(keyword: &str) -> bool {
    CUMULATIVE.contains(&keyword)
}

/// Split `keyword value`, `keyword=value` and
/// `keyword = value` forms. Returns lower-cased keyword and
/// the value with one pair of surrounding double quotes
/// removed.
fn split_option(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let kw_end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let keyword = line[..kw_end].to_ascii_lowercase();
    let rest = line[kw_end..].trim_start();
    let rest = rest.strip_prefix('=').map(str::trim_start).unwrap_or(rest);
    let mut value = rest.trim().to_string();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value = value[1..value.len() - 1].to_string();
    }
    Some((keyword, value))
}

/// Untrusted config text quoted in a warning/error: controls
/// and spoof-format stripped, length capped. Warnings reach
/// the UI/log; a hostile keyword must not carry ESC/bidi
/// into them (proof round 10).
fn note_safe(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(48)
        .collect();
    if text.chars().take(49).count() > 48 {
        out.push('\u{2026}');
    }
    out
}

/// Parse config text into blocks. Never fails wholesale:
/// problems land in `errors`/`warnings` with line numbers
/// and parsing continues, because a preview tool that
/// refuses the whole file over one bad line helps nobody.
pub fn parse(text: &str) -> ParseReport {
    let mut report = ParseReport::default();
    if text.len() > MAX_CONFIG_BYTES {
        report.errors.push(ParseIssue {
            line: 0,
            message: format!(
                "config is {} bytes; cap is {MAX_CONFIG_BYTES}, nothing parsed",
                text.len()
            ),
        });
        return report;
    }
    let mut current: Option<Block> = None;
    let flush = |report: &mut ParseReport, current: &mut Option<Block>| {
        if let Some(block) = current.take() {
            if report.config.blocks.len() < MAX_BLOCKS {
                report.config.blocks.push(block);
            } else {
                report.warnings.push(ParseIssue {
                    line: block.line,
                    message: format!("block cap ({MAX_BLOCKS}) reached; block dropped"),
                });
            }
        }
    };
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        if lineno > MAX_LINES {
            report.warnings.push(ParseIssue {
                line: lineno,
                message: format!("line cap ({MAX_LINES}) reached; rest ignored"),
            });
            break;
        }
        let Some((keyword, value)) = split_option(raw) else {
            continue;
        };
        if value.chars().count() > MAX_VALUE_CHARS {
            report.errors.push(ParseIssue {
                line: lineno,
                message: format!(
                    "value for '{}' exceeds {MAX_VALUE_CHARS} chars; line skipped",
                    note_safe(&keyword)
                ),
            });
            continue;
        }
        match keyword.as_str() {
            "host" => {
                flush(&mut report, &mut current);
                let all_patterns: Vec<String> = value
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect();
                // Truncating the list could drop a `!`
                // negation past the cap and apply the block
                // to the very host it excluded. An over-cap
                // line is refused whole (empty patterns match
                // nothing) and reported (proof round 6).
                let patterns = if all_patterns.len() > MAX_PATTERNS {
                    report.errors.push(ParseIssue {
                        line: lineno,
                        message: format!(
                            "Host line has more than {MAX_PATTERNS} patterns; block refused"
                        ),
                    });
                    Vec::new()
                } else {
                    all_patterns
                };
                if patterns.is_empty() {
                    report.errors.push(ParseIssue {
                        line: lineno,
                        message: "Host line with no patterns".into(),
                    });
                }
                current = Some(Block {
                    kind: BlockKind::Host(patterns),
                    options: Vec::new(),
                    line: lineno,
                });
            }
            "match" => {
                flush(&mut report, &mut current);
                let all_criteria: Vec<String> =
                    value.split_whitespace().map(str::to_string).collect();
                // Same truncation hazard as Host: dropping a
                // trailing `exec`/negation criterion would let
                // the block apply. Refuse the block whole.
                let criteria = if all_criteria.len() > MAX_PATTERNS {
                    report.errors.push(ParseIssue {
                        line: lineno,
                        message: format!(
                            "Match line has more than {MAX_PATTERNS} criteria; block refused"
                        ),
                    });
                    Vec::new()
                } else {
                    all_criteria
                };
                if criteria.is_empty() {
                    report.errors.push(ParseIssue {
                        line: lineno,
                        message: "Match line with no criteria".into(),
                    });
                }
                current = Some(Block {
                    kind: BlockKind::Match(criteria),
                    options: Vec::new(),
                    line: lineno,
                });
            }
            "include" => {
                // Recorded, never followed: this layer does no
                // filesystem access, and an Include can pull
                // in files the preview never showed.
                report.config.includes.push(value);
                report.warnings.push(ParseIssue {
                    line: lineno,
                    message: "Include recorded but not followed by the planner".into(),
                });
            }
            _ => {
                if !is_known(&keyword) {
                    report.warnings.push(ParseIssue {
                        line: lineno,
                        message: format!(
                            "unknown keyword '{}' (ssh may ignore or reject it)",
                            note_safe(&keyword)
                        ),
                    });
                }
                if value.is_empty() {
                    report.errors.push(ParseIssue {
                        line: lineno,
                        message: format!("keyword '{}' with no value", note_safe(&keyword)),
                    });
                    continue;
                }
                let block = current.get_or_insert_with(|| Block {
                    kind: BlockKind::Global,
                    options: Vec::new(),
                    line: lineno,
                });
                if block.options.len() >= MAX_OPTIONS_PER_BLOCK {
                    report.warnings.push(ParseIssue {
                        line: lineno,
                        message: format!(
                            "option cap ({MAX_OPTIONS_PER_BLOCK}) for block at line {}; option dropped",
                            block.line
                        ),
                    });
                    continue;
                }
                block.options.push(SshOption {
                    keyword,
                    value,
                    line: lineno,
                });
            }
        }
    }
    flush(&mut report, &mut current);
    report
}

/// ssh glob match: `*` any run, `?` one char. Iterative
/// two-pointer matcher, linear-ish and allocation-free, so
/// a hostile pattern cannot backtrack the UI to death.
/// Pattern/text past [`MAX_VALUE_CHARS`] never match
/// (proof 16: both sides were collected whole into
/// `Vec<char>` despite the allocation-free doc).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
        || text.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
    {
        return false;
    }
    fn next(s: &str, at: usize) -> Option<(char, usize)> {
        s[at..].chars().next().map(|c| (c, at + c.len_utf8()))
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    // (pattern index after the star, text index the star
    // has consumed up to) for backtracking.
    let mut star: Option<(usize, usize)> = None;
    while ti < text.len() {
        let (tc, tnext) = next(text, ti).expect("ti is a char boundary");
        match next(pattern, pi) {
            Some(('?', pnext)) => {
                pi = pnext;
                ti = tnext;
            }
            Some(('*', pnext)) => {
                star = Some((pnext, ti));
                pi = pnext;
            }
            Some((pc, pnext)) if pc == tc => {
                pi = pnext;
                ti = tnext;
            }
            _ => match star {
                Some((pnext, mark)) => {
                    let (_, mnext) = next(text, mark).expect("mark is a char boundary");
                    star = Some((pnext, mnext));
                    pi = pnext;
                    ti = mnext;
                }
                None => return false,
            },
        }
    }
    while let Some(('*', pnext)) = next(pattern, pi) {
        pi = pnext;
    }
    pi == pattern.len()
}

/// Does a `Host` pattern list match `alias`? A negated
/// match vetoes the block even if a positive pattern also
/// matches (ssh_config(5) semantics).
pub fn host_patterns_match(patterns: &[String], alias: &str) -> bool {
    // Past the parser's pattern cap the deciding pattern
    // could hide beyond examination: refuse whole
    // (proof 16).
    if patterns.len() > MAX_PATTERNS {
        return false;
    }
    let mut positive = false;
    for pattern in patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if glob_match(negated, alias) {
                return false;
            }
        } else if glob_match(pattern, alias) {
            positive = true;
        }
    }
    positive
}

/// Literal (non-glob, non-negated) host aliases, in file
/// order, de-duplicated — the completion/favourites list.
pub fn literal_hosts(config: &SshConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Forged configs are bounded like parsed ones: block
    // count, patterns per block (the parser refuses Host
    // lines past MAX_PATTERNS), and no control/spoof-format
    // names echoed into the completion list (proof25).
    for block in config.blocks.iter().take(MAX_BLOCKS) {
        if let BlockKind::Host(patterns) = &block.kind {
            if patterns.len() > MAX_PATTERNS {
                continue;
            }
            for pattern in patterns {
                if !pattern.starts_with('!')
                    && !pattern.contains(['*', '?'])
                    && !pattern
                        .chars()
                        .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
                    && seen.insert(pattern.as_str())
                {
                    out.push(pattern.clone());
                }
            }
        }
    }
    out
}

/// Context a resolution runs against. All caller-supplied;
/// nothing is probed from the host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolveContext {
    pub local_user: String,
    pub local_host: String,
    pub home_dir: String,
}

/// One parsed port forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    pub kind: ForwardKind,
    /// Bind address; empty means ssh's default (localhost,
    /// or wildcard with `GatewayPorts`).
    pub bind: String,
    pub listen_port: u16,
    /// Destination host (empty for dynamic/SOCKS).
    pub dest_host: String,
    pub dest_port: u16,
    /// Unix-socket path form, when used instead of host:port.
    pub socket_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

fn parse_port(text: &str) -> Option<u16> {
    // Port 0 is meaningful in forwards (kernel picks), so it
    // parses; callers that need a real port check separately.
    text.parse::<u32>()
        .ok()
        .filter(|p| *p <= 65535)
        .map(|p| p as u16)
}

/// Split `[bind:]port` honouring bracketed IPv6.
fn split_bind_port(text: &str) -> Option<(String, u16)> {
    if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']')?;
        let addr = &rest[..close];
        let port = rest[close + 1..].strip_prefix(':')?;
        return Some((addr.to_string(), parse_port(port)?));
    }
    match text.rsplit_once(':') {
        Some((bind, port)) if !bind.is_empty() && !bind.contains(':') => {
            Some((bind.to_string(), parse_port(port)?))
        }
        _ => Some((String::new(), parse_port(text)?)),
    }
}

/// Parse one forward value. `None` on malformed input; the
/// resolver records a warning rather than guessing.
pub fn parse_forward(kind: ForwardKind, value: &str) -> Option<Forward> {
    // Over-cap values refuse before splitting whole
    // (proof16 supplement).
    if value.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS {
        return None;
    }
    let parts: Vec<&str> = value.split_whitespace().collect();
    match kind {
        ForwardKind::Dynamic => {
            if parts.len() != 1 {
                return None;
            }
            let (bind, listen_port) = split_bind_port(parts[0])?;
            Some(Forward {
                kind,
                bind,
                listen_port,
                dest_host: String::new(),
                dest_port: 0,
                socket_path: String::new(),
            })
        }
        ForwardKind::Local | ForwardKind::Remote => {
            if parts.len() != 2 {
                return None;
            }
            // Unix-socket forms: each side must independently
            // be an absolute (or ~/) socket path or a valid
            // port form. A stray '/' in a hostname is not a
            // socket forward (proof round 10).
            let is_socket = |side: &str| {
                (side.starts_with('/') || side.starts_with("~/"))
                    && side.len() <= 512
                    && !side.chars().any(|c| c.is_control())
            };
            if is_socket(parts[0]) || is_socket(parts[1]) {
                let listen_ok = is_socket(parts[0]) || split_bind_port(parts[0]).is_some();
                let dest_ok = is_socket(parts[1])
                    || split_bind_port(parts[1])
                        .is_some_and(|(host, port)| !host.is_empty() && port != 0);
                if !listen_ok || !dest_ok {
                    return None;
                }
                return Some(Forward {
                    kind,
                    bind: String::new(),
                    listen_port: 0,
                    dest_host: String::new(),
                    dest_port: 0,
                    socket_path: format!("{} -> {}", parts[0], parts[1]),
                });
            }
            if parts[0].contains('/') || parts[1].contains('/') {
                return None;
            }
            let (bind, listen_port) = split_bind_port(parts[0])?;
            let (dest_host, dest_port) = split_bind_port(parts[1])?;
            if dest_host.is_empty() || dest_port == 0 {
                return None;
            }
            Some(Forward {
                kind,
                bind,
                listen_port,
                dest_host,
                dest_port,
                socket_path: String::new(),
            })
        }
    }
}

/// The effective options for one alias after first-value-wins
/// resolution. Modelled fields are typed; everything else
/// known lands in `extras` (lower-cased keyword → value).
/// `Debug` carries counts/presence only: command hooks,
/// identity paths and extras values never reach a log
/// through it (proof 16).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EffectiveHost {
    pub alias: String,
    pub hostname: String,
    pub user: String,
    pub port: u16,
    pub identity_files: Vec<String>,
    pub certificate_files: Vec<String>,
    pub forwards: Vec<Forward>,
    pub proxy_jump: Option<String>,
    /// Present but never planned into an argv.
    pub proxy_command: Option<String>,
    pub local_command: Option<String>,
    pub remote_command: Option<String>,
    pub strict_host_key_checking: Option<String>,
    pub forward_agent: Option<String>,
    pub extras: BTreeMap<String, String>,
    /// Blocks that contributed, by opening line.
    pub matched_block_lines: Vec<usize>,
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for EffectiveHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectiveHost")
            .field(
                "alias",
                &crate::host_osc::sanitize_host_text(&self.alias, 64),
            )
            .field("port", &self.port)
            .field("identity_files", &self.identity_files.len())
            .field("certificate_files", &self.certificate_files.len())
            .field("forwards", &self.forwards.len())
            .field("proxy_jump", &self.proxy_jump.is_some())
            .field("proxy_command", &self.proxy_command.is_some())
            .field("local_command", &self.local_command.is_some())
            .field("remote_command", &self.remote_command.is_some())
            .field("extras", &self.extras.len())
            .field("matched_block_lines", &self.matched_block_lines.len())
            .field("warnings", &self.warnings.len())
            .finish_non_exhaustive()
    }
}

fn truthy(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "yes" | "true" | "on" | "1"
    )
}

/// Evaluate `Match` criteria. Fail-closed: an unknown
/// criterion, or `exec` (which we will not run), makes the
/// block not match and records why.
fn match_criteria(
    criteria: &[String],
    alias: &str,
    effective_user: &str,
    ctx: &ResolveContext,
    warnings: &mut Vec<String>,
) -> bool {
    // Forged criteria past the parser cap refuse whole
    // instead of minting a warning per token (proof16
    // supplement).
    if criteria.len() > MAX_PATTERNS {
        if warnings.len() < 32 {
            warnings.push(format!(
                "Match block has more than {MAX_PATTERNS} criteria; block treated as non-matching"
            ));
        }
        return false;
    }
    let mut i = 0;
    let mut any = false;
    while i < criteria.len() {
        let token = criteria[i].to_ascii_lowercase();
        let (negated, name) = match token.strip_prefix('!') {
            Some(rest) => (true, rest.to_string()),
            None => (false, token),
        };
        let verdict = match name.as_str() {
            "all" => Some(true),
            // Two-pass canonicalisation is not modelled; the
            // block is treated as matching so its options are
            // visible in the preview, with a note.
            "canonical" | "final" => {
                warnings.push(format!(
                    "Match {name}: canonicalisation pass not modelled; block shown as matching"
                ));
                Some(true)
            }
            "tagged" | "command" => {
                // No tag/command subject exists in this
                // planner. Matching against "" made
                // `Match command *` apply unconditionally;
                // fail closed like `exec` (proof round 6).
                warnings.push(format!(
                    "Match {name} criterion has no subject in the planner; block treated as non-matching"
                ));
                return false;
            }
            "host" | "originalhost" | "user" | "localuser" => {
                let Some(patterns) = criteria.get(i + 1) else {
                    warnings.push(format!("Match {name} with no pattern list"));
                    return false;
                };
                i += 1;
                let subject = match name.as_str() {
                    "host" | "originalhost" => alias,
                    "user" => effective_user,
                    _ => ctx.local_user.as_str(),
                };
                if patterns.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS {
                    return false;
                }
                let list: Vec<String> = patterns
                    .split(',')
                    .take(MAX_PATTERNS + 1)
                    .map(str::to_string)
                    .collect();
                Some(host_patterns_match(&list, subject))
            }
            "exec" => {
                warnings.push(
                    "Match exec criterion refused (never executed by the planner); block treated as non-matching"
                        .into(),
                );
                // Consume the command tokens conservatively:
                // everything left belongs to exec.
                return false;
            }
            other => {
                warnings.push(format!(
                    "unknown Match criterion '{}'; block treated as non-matching",
                    note_safe(other)
                ));
                return false;
            }
        };
        let verdict = verdict.unwrap_or(false);
        if verdict == negated {
            return false;
        }
        any = true;
        i += 1;
    }
    any
}

/// Expand `ssh_config(5)` percent tokens we can honour
/// purely. Unknown/host-state tokens are left literal and
/// reported, never silently dropped.
pub fn expand_tokens(
    value: &str,
    alias: &str,
    hostname: &str,
    user: &str,
    port: u16,
    ctx: &ResolveContext,
) -> (String, Vec<String>) {
    // Expansion is capped: `%h` repeated against a long
    // hostname amplified a 2 KiB value into megabytes, and
    // unknown tokens minted a note each (proof 13). Past
    // the cap the expansion stops and says so once.
    // Examined input is capped too, and the output length
    // is tracked, not recounted per character: empty
    // replacements never grew the output, so the output
    // cap alone let a hostile value scan without bound,
    // and `out.chars().count()` per step was quadratic
    // (proof 16).
    const MAX_EXPANDED_CHARS: usize = 8192;
    const MAX_EXAMINED_CHARS: usize = 16_384;
    const MAX_NOTES: usize = 32;
    let mut out = String::with_capacity(value.len().min(MAX_EXPANDED_CHARS));
    let mut out_chars = 0usize;
    let mut notes = Vec::new();
    let note = |notes: &mut Vec<String>, text: String| {
        if notes.len() < MAX_NOTES {
            notes.push(text);
        }
    };
    let mut chars = value.chars();
    let mut examined = 0usize;
    while let Some(c) = chars.next() {
        examined += 1;
        if examined > MAX_EXAMINED_CHARS || out_chars >= MAX_EXPANDED_CHARS {
            note(
                &mut notes,
                "token expansion cap reached; value truncated".into(),
            );
            break;
        }
        if c != '%' {
            out.push(c);
            out_chars += 1;
            continue;
        }
        examined += 1;
        let replacement: Option<String> = match chars.next() {
            Some('%') => Some("%".into()),
            Some('h') => Some(hostname.to_string()),
            Some('n') => Some(alias.to_string()),
            Some('p') => Some(port.to_string()),
            Some('r') => Some(user.to_string()),
            Some('u') => Some(ctx.local_user.clone()),
            Some('d') => Some(ctx.home_dir.clone()),
            Some('l') => Some(ctx.local_host.clone()),
            Some(other) => {
                note(
                    &mut notes,
                    format!(
                        "token %{} needs host state the planner does not have; left literal",
                        note_safe(&other.to_string())
                    ),
                );
                Some(format!("%{other}"))
            }
            None => {
                note(&mut notes, "trailing lone % left literal".into());
                Some("%".into())
            }
        };
        if let Some(replacement) = replacement {
            let room = MAX_EXPANDED_CHARS.saturating_sub(out_chars);
            let replacement_chars = replacement.chars().take(room + 1).count();
            if replacement_chars > room {
                out.extend(replacement.chars().take(room));
                note(
                    &mut notes,
                    "token expansion cap reached; value truncated".into(),
                );
                break;
            }
            out_chars += replacement_chars;
            out.push_str(&replacement);
        }
    }
    (out, notes)
}

/// Resolve one alias against the config: walk blocks in
/// file order, first obtained scalar wins, cumulative
/// options append (bounded).
pub fn resolve(config: &SshConfig, alias: &str, ctx: &ResolveContext) -> EffectiveHost {
    let mut eff = EffectiveHost {
        alias: alias.to_string(),
        hostname: alias.to_string(),
        user: ctx.local_user.clone(),
        port: 22,
        ..Default::default()
    };
    // proof21: HashSet, not a linear Vec scan per option
    // (forged configs: caps are per-block, the product was
    // quadratic), plus an aggregate examined-options cap.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut examined_options = 0usize;
    // Forged configs are bounded like parsed ones: past
    // the block cap the rest is not examined (proof 13).
    if config.blocks.len() > MAX_BLOCKS {
        eff.warnings.push(format!(
            "block cap ({MAX_BLOCKS}) reached; later blocks not examined"
        ));
    }
    for block in config.blocks.iter().take(MAX_BLOCKS) {
        let applies = match &block.kind {
            BlockKind::Global => true,
            BlockKind::Host(patterns) => host_patterns_match(patterns, alias),
            BlockKind::Match(criteria) => {
                match_criteria(criteria, alias, &eff.user.clone(), ctx, &mut eff.warnings)
            }
        };
        if !applies {
            continue;
        }
        eff.matched_block_lines.push(block.line);
        if block.options.len() > MAX_OPTIONS_PER_BLOCK {
            eff.warnings.push(format!(
                "option cap ({MAX_OPTIONS_PER_BLOCK}) for block at line {}; later options not examined",
                block.line
            ));
        }
        for option in block.options.iter().take(MAX_OPTIONS_PER_BLOCK) {
            examined_options += 1;
            if examined_options > 16_384 {
                if !eff
                    .warnings
                    .iter()
                    .any(|w| w.contains("aggregate option cap"))
                {
                    eff.warnings.push(
                        "aggregate option cap (16384) reached; later options not examined"
                            .to_string(),
                    );
                }
                break;
            }
            let key = option.keyword.as_str();
            // The parser lower-cases keywords; a forged
            // non-canonical keyword must not silently land
            // in extras while modelled fields keep defaults.
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                if eff.warnings.len() < 512 {
                    eff.warnings.push(format!(
                        "line {}: non-canonical keyword '{}' ignored",
                        option.line,
                        note_safe(key)
                    ));
                }
                continue;
            }
            if !is_cumulative(key) && !seen.insert(key.to_string()) {
                continue; // first obtained value wins
            }
            match key {
                "hostname" => eff.hostname = option.value.clone(),
                "user" => eff.user = option.value.clone(),
                "port" => match parse_port(&option.value).filter(|p| *p != 0) {
                    Some(p) => eff.port = p,
                    None => eff.warnings.push(format!(
                        "line {}: invalid Port '{}'; keeping {}",
                        option.line,
                        note_safe(&option.value),
                        eff.port
                    )),
                },
                "identityfile" => {
                    if eff.identity_files.len() < MAX_IDENTITY_FILES {
                        eff.identity_files.push(option.value.clone());
                    } else if !eff.warnings.iter().any(|w| w.contains("identity file cap")) {
                        eff.warnings.push(format!(
                            "identity file cap ({MAX_IDENTITY_FILES}) reached; later identity files dropped"
                        ));
                    }
                }
                "certificatefile" => {
                    if eff.certificate_files.len() < MAX_IDENTITY_FILES {
                        eff.certificate_files.push(option.value.clone());
                    } else if !eff
                        .warnings
                        .iter()
                        .any(|w| w.contains("certificate file cap"))
                    {
                        eff.warnings.push(format!(
                            "certificate file cap ({MAX_IDENTITY_FILES}) reached; later certificate files dropped"
                        ));
                    }
                }
                "localforward" | "remoteforward" | "dynamicforward" => {
                    let kind = match key {
                        "localforward" => ForwardKind::Local,
                        "remoteforward" => ForwardKind::Remote,
                        _ => ForwardKind::Dynamic,
                    };
                    match parse_forward(kind, &option.value) {
                        Some(f) if eff.forwards.len() < MAX_FORWARDS => eff.forwards.push(f),
                        Some(_) => eff
                            .warnings
                            .push(format!("forward cap ({MAX_FORWARDS}) reached")),
                        None => eff.warnings.push(format!(
                            "line {}: malformed {key} '{}'",
                            option.line,
                            note_safe(&option.value)
                        )),
                    }
                }
                "proxyjump" => {
                    eff.proxy_jump = if option.value.eq_ignore_ascii_case("none") {
                        None
                    } else {
                        Some(option.value.clone())
                    }
                }
                "proxycommand" => {
                    eff.proxy_command = if option.value.eq_ignore_ascii_case("none") {
                        None
                    } else {
                        Some(option.value.clone())
                    }
                }
                "localcommand" => eff.local_command = Some(option.value.clone()),
                "remotecommand" => eff.remote_command = Some(option.value.clone()),
                "stricthostkeychecking" => {
                    eff.strict_host_key_checking = Some(option.value.to_ascii_lowercase())
                }
                "forwardagent" => eff.forward_agent = Some(option.value.to_ascii_lowercase()),
                _ => {
                    if is_cumulative(key) {
                        // SendEnv/SetEnv accumulate across every
                        // occurrence (ssh_config(5)); first-wins
                        // here silently dropped later lines.
                        let entry = eff.extras.entry(key.to_string()).or_default();
                        if entry.len() + option.value.len() + 1 <= 8192 {
                            if !entry.is_empty() {
                                entry.push(' ');
                            }
                            entry.push_str(&option.value);
                        } else {
                            eff.warnings.push(format!(
                                "line {}: cumulative {key} value cap reached; line dropped",
                                option.line
                            ));
                        }
                    } else {
                        eff.extras
                            .entry(key.to_string())
                            .or_insert_with(|| option.value.clone());
                    }
                }
            }
        }
    }
    if eff.warnings.len() > 512 {
        eff.warnings.truncate(511);
        eff.warnings
            .push("further resolution warnings suppressed".into());
    }
    // Token expansion on the fields ssh expands it in.
    let (hostname, notes) = expand_tokens(
        &eff.hostname.clone(),
        alias,
        &eff.hostname.clone(),
        &eff.user,
        eff.port,
        ctx,
    );
    eff.hostname = hostname;
    eff.warnings.extend(notes);
    let identities = std::mem::take(&mut eff.identity_files);
    for identity in identities {
        let (expanded, notes) =
            expand_tokens(&identity, alias, &eff.hostname, &eff.user, eff.port, ctx);
        eff.identity_files.push(expanded);
        eff.warnings.extend(notes);
    }
    eff
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Risk {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

/// Audit one resolved host for the classic dangerous
/// settings. Pure: judges values, never probes the host.
pub fn audit(eff: &EffectiveHost) -> Vec<Risk> {
    let mut risks = Vec::new();
    let mut push = |severity, code, message: String| {
        risks.push(Risk {
            severity,
            code,
            message,
        })
    };
    match eff.strict_host_key_checking.as_deref() {
        Some("no") | Some("off") | Some("false") => push(
            Severity::High,
            "hostkey-checking-off",
            "StrictHostKeyChecking is off: any machine can impersonate this host".into(),
        ),
        Some("accept-new") => push(
            Severity::Info,
            "hostkey-accept-new",
            "StrictHostKeyChecking accept-new: first connection trusts blindly".into(),
        ),
        _ => {}
    }
    for key in ["userknownhostsfile", "globalknownhostsfile"] {
        if let Some(value) = eff.extras.get(key) {
            if value
                .split_whitespace()
                // OpenSSH `none` disables the file too
                // (proof23), same as the null device.
                .any(|p| {
                    p == "/dev/null"
                        || p.eq_ignore_ascii_case("nul")
                        || p.eq_ignore_ascii_case("none")
                })
            {
                push(
                    Severity::High,
                    "known-hosts-discarded",
                    format!("{key} points at the null device: host keys are never remembered"),
                );
            }
        }
    }
    if let Some(agent) = &eff.forward_agent {
        // ForwardAgent also accepts an agent socket path,
        // which enables forwarding exactly like `yes`.
        let agent_path = agent.contains('/') || agent.contains('\\');
        if truthy(agent) || agent_path {
            push(
                Severity::Warning,
                "agent-forwarding",
                "ForwardAgent yes: anyone with root on the remote can use your agent keys".into(),
            );
        }
    }
    if let Some(x11) = eff.extras.get("forwardx11trusted") {
        if truthy(x11) {
            push(
                Severity::Warning,
                "x11-trusted",
                "ForwardX11Trusted yes: remote programs get full X11 access".into(),
            );
        }
    } else if let Some(x11) = eff.extras.get("forwardx11") {
        if truthy(x11) {
            push(
                Severity::Info,
                "x11-forwarding",
                "ForwardX11 yes: remote programs can draw on your display".into(),
            );
        }
    }
    if eff.proxy_command.is_some() {
        push(
            Severity::High,
            "proxy-command",
            "ProxyCommand set: connecting runs a local command (planner never includes it)".into(),
        );
    }
    if let Some(cmd) = &eff.local_command {
        let permitted = eff
            .extras
            .get("permitlocalcommand")
            .map(|v| truthy(v))
            .unwrap_or(false);
        push(
            if permitted {
                Severity::High
            } else {
                Severity::Info
            },
            "local-command",
            format!(
                "LocalCommand set{}: connecting would run a local command",
                if permitted {
                    " and permitted"
                } else {
                    " (inert without PermitLocalCommand)"
                }
            ),
        );
        let _ = cmd;
    }
    if let Some(cmd) = eff.extras.get("knownhostscommand") {
        let _ = cmd;
        push(
            Severity::Warning,
            "known-hosts-command",
            "KnownHostsCommand set: host-key lookup runs a local command".into(),
        );
    }
    if eff.user == "root" {
        push(
            Severity::Info,
            "root-login",
            "User is root: consider a named account plus sudo".into(),
        );
    }
    for forward in &eff.forwards {
        let world = matches!(forward.bind.as_str(), "0.0.0.0" | "*" | "::" | "[::]");
        if world && forward.kind != ForwardKind::Remote {
            push(
                Severity::Warning,
                "forward-world-bound",
                format!(
                    "{:?} forward on port {} binds all interfaces, not just localhost",
                    forward.kind, forward.listen_port
                ),
            );
        }
        if forward.kind == ForwardKind::Dynamic && world {
            push(
                Severity::High,
                "open-socks-proxy",
                format!(
                    "DynamicForward on port {} is an open SOCKS proxy for the network",
                    forward.listen_port
                ),
            );
        }
    }
    if eff
        .extras
        .get("gatewayports")
        .map(|v| truthy(v) || v.eq_ignore_ascii_case("clientspecified"))
        .unwrap_or(false)
    {
        push(
            Severity::Warning,
            "gateway-ports",
            "GatewayPorts allows remote forwards to bind beyond localhost".into(),
        );
    }
    if eff
        .extras
        .get("checkhostip")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "off"))
        .unwrap_or(false)
    {
        push(
            Severity::Info,
            "checkhostip-off",
            "CheckHostIP no: DNS spoofing of the host address goes unnoticed".into(),
        );
    }
    risks.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.code.cmp(b.code)));
    risks
}

/// One hop in a `ProxyJump` chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpHop {
    pub alias: String,
    pub user: String,
    pub hostname: String,
    pub port: u16,
}

/// A connection plan: data only. `argv` never contains a
/// `ProxyCommand`/`LocalCommand`; when one is configured the
/// plan says so in `blocked` and the caller must decide
/// explicitly rather than the planner smuggling it in.
/// `Debug` carries counts only, never argv values.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionPlan {
    pub target: EffectiveHost,
    pub hops: Vec<JumpHop>,
    pub argv: Vec<String>,
    pub risks: Vec<Risk>,
    pub blocked: Option<String>,
}

impl std::fmt::Debug for ConnectionPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionPlan")
            .field("target", &self.target)
            .field("hops", &self.hops.len())
            .field("argv", &self.argv.len())
            .field("risks", &self.risks.len())
            .field("blocked", &self.blocked.is_some())
            .finish()
    }
}

/// Parse one `ProxyJump` element: `[user@]host[:port]`.
fn parse_jump_element(element: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let element = element.trim();
    if element.is_empty() {
        return None;
    }
    let (user, rest) = match element.rsplit_once('@') {
        Some((u, r)) if !u.is_empty() && !r.is_empty() => (Some(u.to_string()), r),
        _ => (None, element),
    };
    // Bare host (no port): split_bind_port would try to
    // read it as a port number, so handle it directly.
    if !rest.starts_with('[') && !rest.contains(':') {
        return Some((user, rest.to_string(), None));
    }
    let (host, port) = split_bind_port(rest)?;
    // Port 0 is invalid for the target and for a jump hop
    // alike; it planned into -J argv (proof25).
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((user, host, Some(port)))
}

/// Local-command hooks that would run on connect
/// (proof23): a permitted LocalCommand and any
/// KnownHostsCommand block the plan like ProxyCommand.
fn command_hook_block(eff: &EffectiveHost) -> Option<String> {
    let permitted = eff
        .extras
        .get("permitlocalcommand")
        .map(|v| truthy(v))
        .unwrap_or(false);
    if eff.local_command.is_some() && permitted {
        return Some("LocalCommand is permitted; connecting would run a local command".to_string());
    }
    if eff.extras.contains_key("knownhostscommand") {
        return Some(
            "KnownHostsCommand is configured; host-key lookup runs a local command".to_string(),
        );
    }
    None
}

/// Resolve `alias` and its whole `ProxyJump` chain
/// (each hop itself resolved against the config, bounded,
/// cycle-checked) into a connection plan.
pub fn plan_connection(
    config: &SshConfig,
    alias: &str,
    ctx: &ResolveContext,
) -> Result<ConnectionPlan, String> {
    if alias.is_empty() || alias.chars().count() > 255 {
        return Err("host alias is empty or over 255 chars".into());
    }
    if alias.starts_with('-') {
        // An alias starting with '-' would be read as an ssh
        // flag by anything that later builds a command line.
        return Err("host alias must not start with '-'".into());
    }
    let target = resolve(config, alias, ctx);
    // The target gets the jump-hop validation (proof24):
    // ssh parses a destination `attacker@evil.example` as
    // user attacker, silently overriding the -l user the
    // plan presents; ','/whitespace/control in either
    // field likewise dials something unlisted.
    let bad_target_user = target.user.chars().any(|c| {
        matches!(c, ',' | '@' | ':')
            || c.is_whitespace()
            || c.is_control()
            || crate::proof3::is_spoof_format(c)
    });
    let bad_target_host = target.hostname.is_empty()
        || target.hostname.chars().any(|c| {
            matches!(c, ',' | '@')
                || c.is_whitespace()
                || c.is_control()
                || crate::proof3::is_spoof_format(c)
        });
    if bad_target_user || bad_target_host {
        return Err(
            "target resolves to a user/hostname that cannot be written safely in an ssh destination"
                .into(),
        );
    }
    let mut hops: Vec<JumpHop> = Vec::new();
    let mut hop_risks: Vec<Risk> = Vec::new();
    let mut chain: Vec<String> = vec![alias.to_string()];
    let mut blocked = None;
    if target.proxy_command.is_some() {
        blocked = Some(
            "ProxyCommand is configured; the planner will not put a local command in the argv"
                .to_string(),
        );
    }
    if blocked.is_none() {
        blocked = command_hook_block(&target);
    }
    // Walk the jump chain depth-first, outermost first
    // (proof21): a hop's own ProxyJump list precedes the hop
    // itself, because ssh must connect through the outer
    // hops to reach it. The previous breadth-first walk
    // pushed each hop before processing its nested jumps,
    // dialling nested chains in reverse.
    let mut stack: Vec<(String, bool)> = match &target.proxy_jump {
        Some(list) => list
            .split(',')
            .map(|e| (e.to_string(), false))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect(),
        None => Vec::new(),
    };
    let mut guard = 0usize;
    while let Some((element, expanded)) = stack.pop() {
        let Some((user, host, port)) = parse_jump_element(&element) else {
            return Err(format!(
                "malformed ProxyJump element '{}'",
                note_safe(&element)
            ));
        };
        if !expanded {
            guard += 1;
            if guard > MAX_JUMP_HOPS {
                return Err(format!("ProxyJump chain exceeds {MAX_JUMP_HOPS} hops"));
            }
            if chain.iter().any(|seen| seen == &host) {
                return Err(format!("ProxyJump cycle through '{}'", note_safe(&host)));
            }
            chain.push(host.clone());
            let hop_eff = resolve(config, &host, ctx);
            if hop_eff.proxy_command.is_some() && blocked.is_none() {
                blocked = Some(format!(
                    "jump host '{host}' uses ProxyCommand; not planned into argv"
                ));
            }
            if blocked.is_none() {
                blocked =
                    command_hook_block(&hop_eff).map(|why| format!("jump host '{host}': {why}"));
            }
            stack.push((element, true));
            if let Some(nested) = &hop_eff.proxy_jump {
                for nested_element in nested.split(',').collect::<Vec<_>>().into_iter().rev() {
                    stack.push((nested_element.to_string(), false));
                }
            }
            continue;
        }
        if hops.len() >= MAX_JUMP_HOPS {
            return Err(format!("ProxyJump chain exceeds {MAX_JUMP_HOPS} hops"));
        }
        let hop_eff = resolve(config, &host, ctx);
        // Hop audit risks belong in the plan (proof24):
        // only the target was audited, so a bastion with
        // StrictHostKeyChecking no contributed no risk.
        for risk in audit(&hop_eff) {
            if !hop_risks.iter().any(|r: &Risk| r.code == risk.code) {
                hop_risks.push(risk);
            }
        }
        let hop = JumpHop {
            alias: host,
            user: user.unwrap_or(hop_eff.user),
            hostname: hop_eff.hostname,
            port: port.unwrap_or(hop_eff.port),
        };
        // The -J list is comma-separated [user@]host[:port]:
        // a resolved user/hostname carrying ',', '@', a lone
        // ':' (port spoof) or whitespace would make ssh dial
        // hops this plan never lists (proof round 10).
        let bad_user = hop.user.chars().any(|c| {
            matches!(c, ',' | '@' | ':')
                || c.is_whitespace()
                || c.is_control()
                || crate::proof3::is_spoof_format(c)
        });
        let host_body = hop
            .hostname
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&hop.hostname);
        let bad_host = hop.hostname.is_empty()
            || hop.hostname.chars().any(|c| {
                matches!(c, ',' | '@')
                    || c.is_whitespace()
                    || c.is_control()
                    || crate::proof3::is_spoof_format(c)
            })
            || host_body.matches(':').count() == 1;
        if bad_user || bad_host {
            return Err(format!(
                "jump host '{}' resolves to a user/hostname that cannot be written safely in a ProxyJump list",
                note_safe(&hop.alias)
            ));
        }
        hops.push(hop);
    }
    let mut risks = audit(&target);
    for risk in hop_risks {
        if !risks.iter().any(|r| r.code == risk.code) {
            risks.push(risk);
        }
    }
    let mut argv: Vec<String> = vec!["ssh".into()];
    if !hops.is_empty() {
        let jump = hops
            .iter()
            .map(|h| {
                let user = if h.user.is_empty() {
                    String::new()
                } else {
                    format!("{}@", h.user)
                };
                // Bracket a bare IPv6 hostname so the port
                // suffix (or its absence) stays unambiguous.
                let host = if h.hostname.contains(':') && !h.hostname.starts_with('[') {
                    format!("[{}]", h.hostname)
                } else {
                    h.hostname.clone()
                };
                if h.port == 22 {
                    format!("{user}{host}")
                } else {
                    format!("{user}{host}:{}", h.port)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        argv.push("-J".into());
        argv.push(jump);
    }
    if target.port != 22 {
        argv.push("-p".into());
        argv.push(target.port.to_string());
    }
    if !target.user.is_empty() && target.user != ctx.local_user {
        argv.push("-l".into());
        argv.push(target.user.clone());
    }
    for identity in &target.identity_files {
        argv.push("-i".into());
        argv.push(identity.clone());
    }
    // `--` so a hostile hostname can never become a flag.
    argv.push("--".into());
    argv.push(target.hostname.clone());
    Ok(ConnectionPlan {
        target,
        hops,
        argv,
        risks,
        blocked,
    })
}

/// Content-light summary for agent/UI lists: counts and
/// risk codes, no paths, no command text. Forged plan
/// fields are sanitised and bounded (proof 16): the
/// summary is an agent/UI surface, not an escape echo.
pub fn summary(plan: &ConnectionPlan) -> String {
    let codes: Vec<String> = plan
        .risks
        .iter()
        .take(16)
        .map(|r| crate::host_osc::sanitize_host_text(r.code, 32))
        .collect();
    format!(
        "{} -> {}@{}:{} via {} hop(s), {} identit(y/ies), {} forward(s), risks [{}{}]{}",
        crate::host_osc::sanitize_host_text(&plan.target.alias, 64),
        crate::host_osc::sanitize_host_text(&plan.target.user, 64),
        crate::host_osc::sanitize_host_text(&plan.target.hostname, 64),
        plan.target.port,
        plan.hops.len(),
        plan.target.identity_files.len(),
        plan.target.forwards.len(),
        codes.join(", "),
        if plan.risks.len() > 16 { ", ..." } else { "" },
        if plan.blocked.is_some() {
            "; BLOCKED: local command hook configured"
        } else {
            ""
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ResolveContext {
        ResolveContext {
            local_user: "remy".into(),
            local_host: "laptop".into(),
            home_dir: "/home/remy".into(),
        }
    }

    const SAMPLE: &str = "\
# comment
Host bastion
    HostName bastion.example.com
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_bastion

Host *.internal !db.internal
    User admin
    ProxyJump bastion
    ForwardAgent no

Host db.internal
    HostName 10.0.0.5
    LocalForward 5432 localhost:5432

Host *
    ServerAliveInterval 60
    IdentityFile ~/.ssh/id_default
    StrictHostKeyChecking accept-new
";

    #[test]
    fn parses_blocks_and_literals() {
        let report = parse(SAMPLE);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.config.blocks.len(), 4);
        assert_eq!(
            literal_hosts(&report.config),
            vec!["bastion", "db.internal"]
        );
    }

    #[test]
    fn first_value_wins_and_cumulative_appends() {
        let report = parse(SAMPLE);
        let eff = resolve(&report.config, "bastion", &ctx());
        assert_eq!(eff.hostname, "bastion.example.com");
        assert_eq!(eff.user, "ops");
        assert_eq!(eff.port, 2222);
        // IdentityFile from the bastion block AND Host *.
        assert_eq!(eff.identity_files.len(), 2);
        assert_eq!(
            eff.extras.get("serveraliveinterval").map(String::as_str),
            Some("60")
        );
    }

    #[test]
    fn negation_vetoes_and_glob_matches() {
        let report = parse(SAMPLE);
        let web = resolve(&report.config, "web.internal", &ctx());
        assert_eq!(web.user, "admin");
        assert_eq!(web.proxy_jump.as_deref(), Some("bastion"));
        let db = resolve(&report.config, "db.internal", &ctx());
        assert_eq!(db.user, "remy"); // negated out of *.internal
        assert_eq!(db.forwards.len(), 1);
        assert_eq!(db.forwards[0].listen_port, 5432);
    }

    #[test]
    fn global_block_overrides_later_blocks() {
        // The famous footgun: global options come first, so
        // first-value-wins makes them beat Host blocks.
        let report = parse("User global\n\nHost x\n    User specific\n");
        let eff = resolve(&report.config, "x", &ctx());
        assert_eq!(eff.user, "global");
    }

    #[test]
    fn equals_form_and_quotes() {
        let report = parse("Host x\n  HostName = \"x.example.com\"\n  Port=2200\n");
        let eff = resolve(&report.config, "x", &ctx());
        assert_eq!(eff.hostname, "x.example.com");
        assert_eq!(eff.port, 2200);
    }

    #[test]
    fn match_criteria_and_exec_refusal() {
        let text = "\
Match user admin
    Port 2201
Match exec \"true\"
    Port 2202
Host y
    User admin
";
        let report = parse(text);
        let eff = resolve(&report.config, "y", &ctx());
        // Match user sees the *local* user before Host applies
        // in file order; remy != admin so neither Match fires.
        assert_eq!(eff.port, 22);
        assert!(eff.warnings.iter().any(|w| w.contains("exec")));
        let admin_ctx = ResolveContext {
            local_user: "admin".into(),
            ..ctx()
        };
        let eff = resolve(&report.config, "y", &admin_ctx);
        assert_eq!(eff.port, 2201);
    }

    #[test]
    fn jump_chain_plan_and_argv() {
        let report = parse(SAMPLE);
        let plan = plan_connection(&report.config, "web.internal", &ctx()).unwrap();
        assert_eq!(plan.hops.len(), 1);
        assert_eq!(plan.hops[0].hostname, "bastion.example.com");
        assert_eq!(plan.hops[0].port, 2222);
        assert!(plan
            .argv
            .windows(2)
            .any(|w| w[0] == "-J" && w[1].contains("ops@bastion.example.com:2222")));
        assert_eq!(plan.argv.last().map(String::as_str), Some("web.internal"));
        assert!(plan.blocked.is_none());
    }

    #[test]
    fn jump_cycle_and_flag_alias_refused() {
        let report = parse("Host a\n ProxyJump b\nHost b\n ProxyJump a\n");
        assert!(plan_connection(&report.config, "a", &ctx()).is_err());
        assert!(plan_connection(&report.config, "-oProxyCommand=evil", &ctx()).is_err());
    }

    #[test]
    fn proxy_command_blocks_and_never_enters_argv() {
        let report = parse("Host x\n ProxyCommand nc -x proxy %h %p\n");
        let plan = plan_connection(&report.config, "x", &ctx()).unwrap();
        assert!(plan.blocked.is_some());
        assert!(!plan.argv.iter().any(|a| a.contains("nc")));
        assert!(plan.risks.iter().any(|r| r.code == "proxy-command"));
    }

    #[test]
    fn audit_flags_classic_footguns() {
        let text = "\
Host *
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    ForwardAgent yes
    DynamicForward 0.0.0.0:1080
    LocalForward 0.0.0.0:8080 localhost:80
";
        let report = parse(text);
        let eff = resolve(&report.config, "anything", &ctx());
        let risks = audit(&eff);
        let codes: Vec<&str> = risks.iter().map(|r| r.code).collect();
        assert!(codes.contains(&"hostkey-checking-off"));
        assert!(codes.contains(&"known-hosts-discarded"));
        assert!(codes.contains(&"agent-forwarding"));
        assert!(codes.contains(&"open-socks-proxy"));
        assert!(codes.contains(&"forward-world-bound"));
        assert_eq!(risks[0].severity, Severity::High);
    }

    #[test]
    fn forwards_parse_ipv6_and_socket_forms() {
        let f = parse_forward(ForwardKind::Local, "[::1]:8080 [2001:db8::1]:80").unwrap();
        assert_eq!(f.bind, "::1");
        assert_eq!(f.dest_host, "2001:db8::1");
        let s = parse_forward(ForwardKind::Remote, "/tmp/remote.sock /tmp/local.sock").unwrap();
        assert!(s.socket_path.contains("remote.sock"));
        assert!(parse_forward(ForwardKind::Local, "99999 host:80").is_none());
        assert!(parse_forward(ForwardKind::Dynamic, "1080 extra").is_none());
    }

    #[test]
    fn token_expansion_and_unknown_tokens() {
        let (out, notes) = expand_tokens(
            "%d/.ssh/id_%r@%h:%p %% %C",
            "alias",
            "host.example.com",
            "ops",
            2222,
            &ctx(),
        );
        assert_eq!(out, "/home/remy/.ssh/id_ops@host.example.com:2222 % %C");
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn glob_matcher_edges() {
        assert!(glob_match("*.example.com", "a.b.example.com"));
        assert!(glob_match("web?", "web1"));
        assert!(!glob_match("web?", "web12"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("a*c", "ab"));
        // Pathological pattern stays fast (no backtracking).
        assert!(!glob_match("*a*a*a*a*a*a*b", &"a".repeat(200)));
    }

    #[test]
    fn parse_bounds_and_issues() {
        let big = "x".repeat(MAX_CONFIG_BYTES + 1);
        let report = parse(&big);
        assert_eq!(report.errors.len(), 1);
        assert!(report.config.blocks.is_empty());
        let report = parse("Host\nMatch\nBogusKeyword value\nHost x\n Port notaport\n");
        assert!(report
            .errors
            .iter()
            .any(|e| e.message.contains("no patterns")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.message.contains("unknown keyword")));
        let eff = resolve(&report.config, "x", &ctx());
        assert_eq!(eff.port, 22);
        assert!(eff.warnings.iter().any(|w| w.contains("invalid Port")));
    }

    #[test]
    fn include_recorded_not_followed() {
        let report = parse("Include ~/.ssh/config.d/*\nHost x\n User ops\n");
        assert_eq!(report.config.includes.len(), 1);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.message.contains("not followed")));
    }

    #[test]
    fn summary_is_content_light() {
        let report = parse(SAMPLE);
        let plan = plan_connection(&report.config, "bastion", &ctx()).unwrap();
        let s = summary(&plan);
        assert!(s.contains("ops@bastion.example.com:2222"));
        assert!(!s.contains("id_bastion"));
    }
}
