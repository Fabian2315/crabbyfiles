//! Windows Defender Firewall (netsh) + macOS (Application Firewall /
//! pf) backends.
//!
//! Both drive the platform's own tools with an argument vector (never
//! a shell): `netsh advfirewall` on Windows,
//! `/usr/libexec/ApplicationFirewall/socketfilterfw` and `pfctl` on
//! macOS. Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**. Tool failures
//! (missing admin rights for pfctl, localized netsh output, ...) are
//! surfaced as warnings with an unavailable/partial snapshot rather
//! than invented rules.
//!
//! Known limitation: `netsh` output is localized on non-English
//! Windows; the parser understands the English field labels. When no
//! rules parse but netsh answered, the snapshot says so explicitly.

use crate::{
    parse_netsh_rule, parse_pf_rules, Action, Backend, Direction, FirewallStatus, Profile,
    Protocol, Rule, Snapshot, MAX_BACKEND_LINE_BYTES, MAX_BACKEND_TEXT_BYTES, MAX_PARSE_RULES,
};

// ---------- netsh parsers ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetshProfile {
    pub profile: Profile,
    pub state_on: Option<bool>,
    pub default_inbound: Option<Action>,
    pub default_outbound: Option<Action>,
}

/// Exact netsh policy token -> (is_inbound, action). Lookalikes
/// (`AllowInboundEvil`) are not policy tokens.
fn policy_token(word: &str) -> Option<(bool, Action)> {
    // No trim: a padded segment is not a policy token.
    Some(match word {
        "BlockInbound" | "BlockInboundAlways" => (true, Action::Block),
        "AllowInbound" => (true, Action::Allow),
        "BlockOutbound" => (false, Action::Block),
        "AllowOutbound" => (false, Action::Allow),
        _ => return None,
    })
}

/// Parse `netsh advfirewall show allprofiles`:
/// ```text
/// Domain Profile Settings:
/// ----------------------------------------------------------------------
/// State                                 ON
/// Firewall Policy                       BlockInbound,AllowOutbound
/// ...
/// Private Profile Settings:
/// State                                 ON
/// Firewall Policy                       BlockInbound,AllowOutbound
/// Public Profile Settings:
/// State                                 OFF
/// ```
pub fn parse_netsh_profiles(text: &str) -> Vec<NetshProfile> {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return Vec::new();
    }
    let mut out: Vec<NetshProfile> = Vec::new();
    let mut seen_headings: Vec<String> = Vec::new();
    // Inside a duplicated section: its fields are ignored whole, so
    // a repeated Public section cannot flip the real OFF to ON.
    let mut in_duplicate = false;
    // First State/Policy line per profile wins even when malformed
    // or conflicting (value stays unknown, later lines are spoofs).
    let mut state_seen: Vec<usize> = Vec::new();
    let mut policy_seen: Vec<usize> = Vec::new();
    for line in text.lines() {
        if line.len() > MAX_BACKEND_LINE_BYTES {
            continue;
        }
        // Exact netsh lines: no trim repair of a padded
        // heading/state line into a profile verdict.
        let lower = line.to_ascii_lowercase();
        if lower.ends_with("profile settings:") {
            // Exact headings only: a lookalike ("PublicEvil ..."),
            // a case variant, or an unknown section must not
            // mint a profile verdict (its fields are ignored).
            let profile = match line {
                "Public Profile Settings:" => Profile::Public,
                // Domain is the managed variant of Private for our model.
                "Private Profile Settings:" | "Domain Profile Settings:" => Profile::Home,
                _ => {
                    in_duplicate = true;
                    continue;
                }
            };
            if seen_headings.iter().any(|h| h == line) {
                in_duplicate = true;
                continue;
            }
            seen_headings.push(line.to_string());
            in_duplicate = false;
            if out.len() >= 64 {
                in_duplicate = true;
                continue;
            }
            out.push(NetshProfile {
                profile,
                state_on: None,
                default_inbound: None,
                default_outbound: None,
            });
            continue;
        }
        if in_duplicate || out.is_empty() {
            continue;
        }
        let idx = out.len() - 1;
        let cur = &mut out[idx];
        // Exact label: `StateON`/`StateEvil ON` are not the field,
        // and the value column is ASCII spaces with exact
        // ON/OFF (no case-fold or NBSP/tab repair).
        if let Some(rest) = line.strip_prefix("State").filter(|r| r.starts_with(' ')) {
            if state_seen.contains(&idx) {
                continue;
            }
            state_seen.push(idx);
            match rest.trim_start_matches(' ') {
                "ON" => cur.state_on = Some(true),
                "OFF" => cur.state_on = Some(false),
                _ => {}
            }
        } else if let Some(rest) = line
            .strip_prefix("Firewall Policy")
            .filter(|r| r.starts_with(' '))
        {
            if policy_seen.contains(&idx) {
                continue;
            }
            policy_seen.push(idx);
            // "BlockInbound,AllowOutbound": exact tokens only, and a
            // direction named twice with different actions is
            // conflicting evidence (unknown), never last-wins.
            let (mut inbound, mut outbound) = (None, None);
            let (mut inbound_conflict, mut outbound_conflict) = (false, false);
            let mut unknown_token = false;
            for part in rest.trim_start_matches(' ').split(',') {
                match policy_token(part) {
                    Some((true, a)) => {
                        if inbound.is_some_and(|x| x != a) {
                            inbound_conflict = true;
                        }
                        inbound = Some(a);
                    }
                    Some((false, a)) => {
                        if outbound.is_some_and(|x| x != a) {
                            outbound_conflict = true;
                        }
                        outbound = Some(a);
                    }
                    // An unknown/empty token is conflicting
                    // evidence; the recognised half must not
                    // survive as a clean policy verdict.
                    None => unknown_token = true,
                }
            }
            cur.default_inbound = if inbound_conflict || unknown_token {
                None
            } else {
                inbound
            };
            cur.default_outbound = if outbound_conflict || unknown_token {
                None
            } else {
                outbound
            };
        }
    }
    out
}

/// Parse `netsh advfirewall firewall show rule name=all` (many record
/// blocks separated by dashed lines). Duplicate rule names are common
/// on Windows, so ids get a `#n` suffix to stay unique in a snapshot.
pub fn parse_netsh_rules(text: &str) -> Vec<Rule> {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return Vec::new();
    }
    let mut rules: Vec<Rule> = Vec::new();
    let mut block = String::new();
    // Name counts in a map: counting by scanning all prior rules per
    // record is quadratic on a large netsh dump.
    let mut name_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut flush = |block: &str, rules: &mut Vec<Rule>| {
        if rules.len() >= MAX_PARSE_RULES {
            return;
        }
        if block.contains("Rule Name:") {
            if let Some(mut rule) = parse_netsh_rule(block) {
                let dup = name_counts.get(&rule.name).copied().unwrap_or(0);
                if dup > 0 {
                    rule.id = format!("windows:{}#{}", rule.name, dup + 1);
                }
                *name_counts.entry(rule.name.clone()).or_insert(0) += 1;
                rules.push(rule);
            }
        }
    };
    for line in text.lines() {
        // netsh prints "Rule Name: X" then a dashed separator, then
        // the fields — so records split on Rule Name, not on dashes.
        if line.trim_start().starts_with("Rule Name:") && block.contains("Rule Name:") {
            flush(&block, &mut rules);
            block.clear();
        }
        // One record block is small; an unbounded block (no Rule
        // Name separator) must not clone the whole input.
        if block.len() + line.len() <= 64 * 1024 {
            block.push_str(line);
            block.push('\n');
        }
    }
    flush(&block, &mut rules);
    rules
}

/// Build a snapshot from netsh profile + rule text. Pure.
pub fn snapshot_from_netsh(profiles_text: &str, rules_text: Option<&str>) -> Snapshot {
    let profiles = parse_netsh_profiles(profiles_text);
    let mut rules = rules_text.map(parse_netsh_rules).unwrap_or_default();
    let any_on = profiles.iter().any(|p| p.state_on == Some(true));
    let all_known_off = !profiles.is_empty() && profiles.iter().all(|p| p.state_on == Some(false));
    let enabled = if any_on {
        Some(true)
    } else if all_known_off {
        Some(false)
    } else {
        None
    };
    // Rules in a firewall that is off (or whose state is
    // unknown) are configured, not in effect.
    if enabled != Some(true) {
        for r in &mut rules {
            r.enabled = false;
        }
    }
    let current = profiles
        .iter()
        .find(|p| p.state_on == Some(true))
        .or_else(|| profiles.first());
    let mut warnings = Vec::new();
    if profiles.is_empty() {
        warnings.push(
            "netsh answered but no profile sections were understood (localized Windows output is not parsed yet)"
                .into(),
        );
    }
    if let Some(text) = rules_text {
        if rules.is_empty() && text.contains("Rule Name") {
            warnings.push("netsh listed rules but none could be parsed".into());
        }
    }
    let detail = if profiles.is_empty() {
        "Read from netsh advfirewall (profile state not understood)".to_string()
    } else {
        let parts: Vec<String> = profiles
            .iter()
            .map(|p| {
                format!(
                    "{} {}",
                    p.profile.label(),
                    match p.state_on {
                        Some(true) => "ON",
                        Some(false) => "OFF",
                        None => "unknown",
                    }
                )
            })
            .collect();
        format!(
            "Windows Defender Firewall via netsh advfirewall: {} (unverified on hardware)",
            parts.join(", ")
        )
    };
    Snapshot {
        captured_at: crate::now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::WindowsDefender,
            // Garbage in, unavailable out — never a readable-looking
            // snapshot with invented state.
            available: !profiles.is_empty() || !rules.is_empty(),
            enabled,
            profile: current.map(|p| p.profile).unwrap_or(Profile::All),
            default_inbound: current.and_then(|p| p.default_inbound),
            default_outbound: current.and_then(|p| p.default_outbound),
            detail,
            privileged: crate::is_privileged(),
        },
        rules,
        warnings,
    }
}

// ---------- macOS parsers ----------

/// `socketfilterfw --getglobalstate`:
/// "Firewall is enabled. (State = 1)" / "Firewall is disabled. (State = 0)"
/// State 2 = block all incoming.
pub fn parse_socketfilterfw_state(text: &str) -> Option<bool> {
    if text.len() > MAX_BACKEND_LINE_BYTES {
        return None;
    }
    // Exact tool grammar: "Firewall is enabled. (State = 1)".
    // Case-folding, NBSP/tab padding, doubled spaces or format
    // chars repair foreign text into an enabled verdict the
    // tool never printed.
    if text.chars().any(|c| {
        (c.is_whitespace() && c != ' ' && c != '\n')
            || crate::has_identity_format_char(&c.to_string())
    }) {
        return None;
    }
    let prose = |phrase: &str| {
        text.match_indices(phrase).any(|(i, _)| {
            text[..i]
                .chars()
                .next_back()
                .is_none_or(|c| c == ' ' || c == '\n' || c == '(')
                && text[i + phrase.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| c == '.' || c == ' ' || c == '\n')
        })
    };
    // A case-variant prose/state spelling is foreign text
    // claiming the verdict; it poisons the whole reading
    // rather than letting the exact half stand alone.
    let lower = text.to_ascii_lowercase();
    if (lower.contains("firewall is enabled") && !text.contains("Firewall is enabled"))
        || (lower.contains("firewall is disabled") && !text.contains("Firewall is disabled"))
        || lower.matches("state =").count() != text.matches("State =").count()
    {
        return None;
    }
    let prose_on = prose("Firewall is enabled");
    let prose_off = prose("Firewall is disabled");
    if prose_on && prose_off {
        return None;
    }
    // Exact state tokens: "State = 1" with single ASCII spaces.
    // Every occurrence must agree; an unrecognised state is
    // unknown, never guessed from the prose around it.
    let mut state: Option<Option<bool>> = None;
    for (at, _) in text.match_indices("State =") {
        let rest = &text[at + "State =".len()..];
        let Some(rest) = rest.strip_prefix(' ') else {
            return None;
        };
        if rest.starts_with(' ') {
            return None;
        }
        let token: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let boundary_ok = rest[token.len()..]
            .chars()
            .next()
            .is_none_or(|c| c == ' ' || c == '\n' || c == ')');
        let value = if !boundary_ok {
            None
        } else {
            match token.as_str() {
                "1" | "2" => Some(true),
                "0" => Some(false),
                _ => None,
            }
        };
        match state {
            None => state = Some(value),
            Some(prev) if prev != value => return None,
            _ => {}
        }
    }
    // A lowercase/foreign "state =" spelling alongside no exact
    // token is not evidence either way; prose alone below still
    // requires the exact phrase.
    if let Some(value) = state {
        if (prose_on && value == Some(false)) || (prose_off && value == Some(true)) {
            return None;
        }
        return value;
    }
    if prose_on {
        Some(true)
    } else if prose_off {
        Some(false)
    } else {
        None
    }
}

/// `socketfilterfw --listapps`:
/// ```text
/// ALF: total number of apps = 2
///
/// 1 :  /Applications/Safari.app
///      ( Allow incoming connections )
///
/// 2 :  /usr/libexec/sshd-keygen-wrapper
///      ( Block incoming connections )
/// ```
pub fn parse_socketfilterfw_apps(text: &str) -> Vec<Rule> {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return Vec::new();
    }
    let mut rules = Vec::new();
    let mut pending_app: Option<String> = None;
    // Declared total + row numbers seen: a duplicate number or a
    // row beyond the total is spoofed output, not another app.
    let mut total: Option<u32> = None;
    let mut seen_nums: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for line in text.lines() {
        if line.len() > MAX_BACKEND_LINE_BYTES || rules.len() >= MAX_PARSE_RULES {
            continue;
        }
        // Exact listapps grammar: ASCII spaces only. Tab/NBSP
        // padding is foreign text, never trim-repaired into a
        // total, row, path or verdict.
        if line.chars().any(|c| c.is_whitespace() && c != ' ') {
            // A malformed total line poisons the bound: rows
            // after it must not mint under no bound at all.
            if line.contains("ALF: total number of apps") {
                total = Some(0);
            }
            pending_app = None;
            continue;
        }
        let line = line.trim_end_matches(' ');
        if let Some(rest) = line.strip_prefix("ALF: total number of apps =") {
            let v = rest.strip_prefix(' ').unwrap_or("");
            let parsed = if !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
            {
                v.parse::<u32>().ok()
            } else {
                None
            };
            // Malformed or repeated/conflicting total poisons the
            // bound: no later row may mint a rule under it.
            total = match (total, parsed) {
                (None, Some(n)) => Some(n),
                _ => Some(0),
            };
            pending_app = None;
            continue;
        }
        if let Some((num, rest)) = line.split_once(" :  ") {
            // Strict numbering: "+2" / "03" are not list rows,
            // and the row shape is exactly `N :  /path`.
            let strict_num = !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !(num.len() > 1 && num.starts_with('0'))
                && num.parse::<u32>().is_ok_and(|n| n > 0);
            if strict_num && rest.starts_with('/') {
                let n: u32 = num.parse().unwrap_or(0);
                if !seen_nums.insert(n) || total.is_some_and(|t| n > t) {
                    pending_app = None;
                    continue;
                }
                let app = rest;
                // Control/format chars in a path can disguise
                // which app a rule belongs to; such a row is
                // skipped, as is a path with no app name.
                let name = app.rsplit('/').next().unwrap_or("");
                pending_app = if name.is_empty()
                    || app.ends_with(' ')
                    || app
                        .chars()
                        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
                    || crate::has_identity_format_char(app)
                {
                    None
                } else {
                    Some(app.to_string())
                };
                continue;
            }
        }
        let verdict_line = line.trim_start_matches(' ');
        if !line.is_empty() && !verdict_line.contains("incoming connections") {
            // A verdict binds only to the app row directly above
            // it; intervening output breaks the pairing.
            pending_app = None;
        }
        if verdict_line.contains("incoming connections") {
            if let Some(app) = pending_app.take() {
                // Exact verdict phrase only: substring matching
                // read `Disallow`/`Not allowed` as Allow. Unknown
                // or negated verdicts are skipped, never guessed.
                // Exact parenthesised verdict only: doubled or
                // missing parens are not the tool's verdict line.
                let action = match verdict_line {
                    "( Block incoming connections )" => Action::Block,
                    "( Allow incoming connections )" => Action::Allow,
                    _ => continue,
                };
                let name = app.rsplit('/').next().unwrap_or(&app).to_string();
                rules.push(Rule {
                    id: format!("macapp:{app}"),
                    name,
                    enabled: true,
                    action,
                    direction: Direction::Inbound,
                    protocol: Protocol::Any,
                    ports: None,
                    app: Some(app),
                    remote: None,
                    profile: Profile::All,
                    backend: Backend::MacPf,
                    handle: None,
                    number: None,
                    raw: line.to_string(),
                });
            }
        }
    }
    // One app, one verdict: differing duplicate rows are
    // ambiguous evidence (neither copy stands); identical
    // copies collapse to the single rule they repeat.
    let mut ambiguous: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for r in &rules {
        if rules.iter().any(|o| o.app == r.app && o.action != r.action) {
            if let Some(app) = &r.app {
                ambiguous.insert(app.clone());
            }
        }
    }
    rules.retain(|r| r.app.as_ref().is_none_or(|a| !ambiguous.contains(a)));
    let mut seen_apps: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    rules.retain(|r| match &r.app {
        Some(app) => seen_apps.insert(app.clone()),
        None => true,
    });
    rules
}

/// `pfctl -s info` first line: "Status: Enabled for 3 days 04:12:33"
/// or "Status: Disabled".
pub fn parse_pfctl_info(text: &str) -> Option<bool> {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return None;
    }
    let mut verdict: Option<Option<bool>> = None;
    for line in text.lines() {
        if line.len() > MAX_BACKEND_LINE_BYTES {
            continue;
        }
        if line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let line = line.trim_end_matches(' ');
        if let Some(rest) = line.strip_prefix("Status:") {
            // Word-bounded verdict (`EnabledEvil` is unknown), and
            // a second Status line must agree with the first: a
            // spoofed tail cannot flip a disabled verdict, and
            // conflicting lines are unknown rather than first-wins.
            // Exact `Status: Enabled` grammar: one ASCII space,
            // exact case, and an ASCII-space/end boundary. A
            // format/NBSP-glued tail is not the verdict word.
            let Some(rest) = rest.strip_prefix(' ') else {
                match verdict {
                    None => verdict = Some(None),
                    Some(prev) if prev.is_some() => return None,
                    _ => {}
                }
                continue;
            };
            if rest.starts_with(' ') {
                match verdict {
                    None => verdict = Some(None),
                    Some(prev) if prev.is_some() => return None,
                    _ => {}
                }
                continue;
            }
            let word = |w: &str| {
                rest.strip_prefix(w)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with(' '))
            };
            let value = if word("Enabled") {
                Some(true)
            } else if word("Disabled") {
                Some(false)
            } else {
                None
            };
            match verdict {
                None => verdict = Some(value),
                Some(prev) if prev != value => return None,
                _ => {}
            }
        }
    }
    verdict.flatten()
}

/// Build a macOS snapshot from whatever could be read. Pure; the
/// caller supplies `None` + a warning for each unreadable source.
pub fn snapshot_from_macos(
    global_state: Option<&str>,
    listapps: Option<&str>,
    pf_rules: Option<&str>,
    pf_info: Option<&str>,
    mut warnings: Vec<String>,
) -> Snapshot {
    let app_fw = global_state.and_then(parse_socketfilterfw_state);
    let pf_on = pf_info.and_then(parse_pfctl_info);
    let enabled = match (app_fw, pf_on) {
        (Some(a), Some(p)) => Some(a || p),
        (Some(a), None) => Some(a),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };
    let mut pf_available = false;
    let mut rules = listapps.map(parse_socketfilterfw_apps).unwrap_or_default();
    // Rules from a layer that is off (or whose state is unknown)
    // are configured, not in effect — same rule as inactive ufw.
    if app_fw != Some(true) {
        for r in &mut rules {
            r.enabled = false;
        }
    }
    if let Some(text) = pf_rules {
        let pf = parse_pf_rules(text);
        // pf parser warnings (partial/oversized/not-represented)
        // are part of the verdict; dropping them presented a
        // partial pf ruleset as complete.
        pf_available = pf.status.available;
        warnings.extend(pf.warnings);
        let mut pf_rules_parsed = pf.rules;
        if pf_on != Some(true) {
            for r in &mut pf_rules_parsed {
                r.enabled = false;
            }
        }
        rules.extend(pf_rules_parsed);
    }
    // Available only on parsed evidence: supplied-but-ununderstood
    // text is unavailable, not a readable-looking snapshot.
    let available = app_fw.is_some() || pf_on.is_some() || pf_available;
    if !available && warnings.is_empty() {
        warnings.push("Neither socketfilterfw nor pfctl could be understood".into());
    }
    let detail = format!(
        "macOS Application Firewall {} / pf {} via socketfilterfw+pfctl (unverified on hardware)",
        match app_fw {
            Some(true) => "ON",
            Some(false) => "OFF",
            None => "unknown",
        },
        match pf_on {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown (pfctl usually needs root)",
        },
    );
    Snapshot {
        captured_at: crate::now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::MacPf,
            available,
            enabled,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail,
            privileged: crate::is_privileged(),
        },
        rules,
        warnings,
    }
}

// ---------- execution ----------

#[cfg(any(windows, target_os = "macos"))]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = crate::run_bounded_cmd(
        prog,
        args,
        std::time::Duration::from_secs(15),
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run {prog}: {e}"))?;
    if out.timed_out {
        return Err(format!("{prog} timed out after 15s"));
    }
    if out.truncated {
        return Err(format!(
            "{prog} output exceeded the capture cap; refusing a partial ruleset"
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            stdout.trim().to_string()
        } else {
            stderr
        };
        Err(format!(
            "{prog} {} failed: {}",
            args.join(" "),
            msg.lines().next().unwrap_or("").trim()
        ))
    }
}

#[cfg(windows)]
pub(crate) fn detect_windows() -> Snapshot {
    match run_capture("netsh", &["advfirewall", "show", "allprofiles"]) {
        Ok(profiles) => {
            let (rules, mut warnings) = match run_capture(
                "netsh",
                &["advfirewall", "firewall", "show", "rule", "name=all"],
            ) {
                Ok(text) => (Some(text), Vec::new()),
                Err(e) => (None, vec![format!("Rule list not read: {e}")]),
            };
            let mut snap = snapshot_from_netsh(&profiles, rules.as_deref());
            snap.warnings.append(&mut warnings);
            snap
        }
        Err(e) => Snapshot {
            captured_at: crate::now_unix_secs(),
            status: FirewallStatus {
                backend: Backend::WindowsDefender,
                available: false,
                enabled: None,
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: format!("Windows Defender Firewall could not be read: {e}"),
                privileged: crate::is_privileged(),
            },
            rules: Vec::new(),
            warnings: vec![e],
        },
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn detect_macos() -> Snapshot {
    const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let mut warnings = Vec::new();
    let mut grab = |prog: &str, args: &[&str], what: &str| -> Option<String> {
        match run_capture(prog, args) {
            Ok(t) => Some(t),
            Err(e) => {
                warnings.push(format!("{what} not read: {e}"));
                None
            }
        }
    };
    let global = grab(
        SOCKETFILTERFW,
        &["--getglobalstate"],
        "Application Firewall state",
    );
    let apps = grab(
        SOCKETFILTERFW,
        &["--listapps"],
        "Application Firewall app list",
    );
    let pf_info = grab("pfctl", &["-s", "info"], "pf status");
    let pf_rules = grab("pfctl", &["-sr"], "pf rules");
    snapshot_from_macos(
        global.as_deref(),
        apps.as_deref(),
        pf_rules.as_deref(),
        pf_info.as_deref(),
        warnings,
    )
}

/// Windows token elevation (TokenElevation == 20) via advapi32 FFI.
#[cfg(windows)]
pub(crate) fn is_privileged_windows() -> bool {
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut u8,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut u8,
            4,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn is_privileged_macos() -> bool {
    extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid is a plain libc getter with no preconditions.
    unsafe { getuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILES: &str = "\
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
LocalFirewallRules                    N/A (GPO-store only)
InboundUserNotification               Enable

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound
Ok.
";

    const RULES: &str = "\
Rule Name:                            Core Networking - DNS (UDP-Out)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out
Profiles:                             Domain,Private,Public
Grouping:                             Core Networking
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             UDP
LocalPort:                            Any
RemotePort:                           53
Edge traversal:                       No
Action:                               Allow

Rule Name:                            Crabby: SSH
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Private
LocalIP:                              Any
RemoteIP:                             192.168.1.0/24
Protocol:                             TCP
LocalPort:                            22
RemotePort:                           Any
Action:                               Allow

Rule Name:                            Crabby: SSH
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Profiles:                             Public
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            2222
Action:                               Block
Ok.
";

    #[test]
    fn netsh_profiles_and_rules_fixture() {
        let profiles = parse_netsh_profiles(PROFILES);
        assert_eq!(profiles.len(), 3);
        assert_eq!(profiles[0].profile, Profile::Home); // Domain
        assert_eq!(profiles[0].state_on, Some(true));
        assert_eq!(profiles[0].default_inbound, Some(Action::Block));
        assert_eq!(profiles[0].default_outbound, Some(Action::Allow));
        assert_eq!(profiles[2].profile, Profile::Public);
        assert_eq!(profiles[2].state_on, Some(false));

        let rules = parse_netsh_rules(RULES);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].direction, Direction::Outbound);
        assert_eq!(rules[0].protocol, Protocol::Udp);
        assert_eq!(rules[1].ports, Some((22, 22)));
        assert_eq!(rules[1].profile, Profile::Home);
        assert_eq!(rules[1].remote.as_deref(), Some("192.168.1.0/24"));
        // Duplicate names get unique ids; disabled state is kept.
        assert_ne!(rules[1].id, rules[2].id);
        assert!(!rules[2].enabled);
        assert_eq!(rules[2].action, Action::Block);

        let snap = snapshot_from_netsh(PROFILES, Some(RULES));
        assert!(snap.status.available);
        assert_eq!(snap.status.enabled, Some(true));
        assert_eq!(snap.rules.len(), 3);
    }

    #[test]
    fn netsh_all_off_and_unparsed() {
        let off = PROFILES.replace("ON", "OFF");
        assert_eq!(snapshot_from_netsh(&off, None).status.enabled, Some(false));
        let snap = snapshot_from_netsh("garbage", None);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty());
    }

    #[test]
    fn macos_parsers_fixture() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        assert_eq!(
            parse_socketfilterfw_state("State = 2"),
            Some(true),
            "block-all counts as on"
        );
        assert_eq!(parse_socketfilterfw_state("???"), None);

        let apps = "\
ALF: total number of apps = 2

1 :  /Applications/Safari.app
     ( Allow incoming connections )

2 :  /usr/libexec/sshd-keygen-wrapper
     ( Block incoming connections )
";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, Action::Allow);
        assert_eq!(rules[0].app.as_deref(), Some("/Applications/Safari.app"));
        assert_eq!(rules[1].action, Action::Block);
        assert_eq!(rules[1].direction, Direction::Inbound);

        assert_eq!(
            parse_pfctl_info("Status: Enabled for 3 days 04:12:33  Debug: Urgent"),
            Some(true)
        );
        assert_eq!(parse_pfctl_info("Status: Disabled"), Some(false));

        let snap = snapshot_from_macos(
            Some("Firewall is enabled. (State = 1)"),
            Some(apps),
            Some("pass in proto tcp from any to any port 22\nblock drop in proto udp from any to any port 53"),
            None,
            vec!["pf status not read: pfctl: /dev/pf: Permission denied".into()],
        );
        assert!(snap.status.available);
        assert_eq!(snap.status.enabled, Some(true));
        assert_eq!(snap.rules.len(), 4, "2 app rules + 2 pf rules");
        assert_eq!(snap.warnings.len(), 1);
    }

    #[test]
    fn hostile_socketfilterfw_unknown_action_and_duplicates() {
        let apps = "1 :  /Applications/A.app\n     ( Frobnicate incoming connections )\n2 :  /Applications/B.app\n     ( Allow incoming connections )\n3 :  /Applications/B.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(
            rules.len(),
            0,
            "unknown action must not default to Allow, and the              differing B duplicates are ambiguous: {rules:?}"
        );
        assert!(!snapshot_from_netsh("garbage", None).status.available);
    }

    #[test]
    fn proof5_socketfilterfw_state_exact_token() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 0)"),
            Some(false)
        );
        // State = 10/20/01 are not states 1/2/0.
        assert_eq!(parse_socketfilterfw_state("(State = 10)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 20)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 01)"), None);
    }
    #[test]
    fn proof16_netsh_duplicate_profile_and_exact_labels() {
        // A repeated Public section must not flip OFF to ON.
        let dup = "Public Profile Settings:\nState OFF\nFirewall Policy BlockInbound,AllowOutbound\nPublic Profile Settings:\nState ON\nFirewall Policy AllowInbound,AllowOutbound\n";
        let profiles = parse_netsh_profiles(dup);
        assert_eq!(profiles.len(), 1, "{profiles:?}");
        assert_eq!(profiles[0].state_on, Some(false));
        assert_eq!(snapshot_from_netsh(dup, None).status.enabled, Some(false));
        // Lookalike labels / policy tokens are not the real fields.
        let evil = "Public Profile Settings:\nStateON\nStateEvil ON\nFirewall PolicyEvil AllowInbound,AllowOutbound\nFirewall Policy AllowInboundEvil,BlockOutboundEvil\n";
        let p = parse_netsh_profiles(evil);
        assert_eq!(p[0].state_on, None, "{p:?}");
        assert_eq!(p[0].default_inbound, None);
        assert_eq!(p[0].default_outbound, None);
        // Conflicting directions in one policy line: unknown, not last-wins.
        let conflict = "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowInbound,AllowOutbound,BlockOutbound\n";
        let p = parse_netsh_profiles(conflict);
        assert_eq!(p[0].default_inbound, None, "{p:?}");
        assert_eq!(p[0].default_outbound, None);
    }

    #[test]
    fn proof16_macos_conflicting_state_evidence_is_unknown() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. Firewall is disabled."),
            None
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is disabled. (State = 1)"),
            None
        );
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 0)"),
            None
        );
        assert_eq!(parse_socketfilterfw_state("(State = 1) (State = 0)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 1abc)"), None);
        assert_eq!(parse_socketfilterfw_state("Firewall is enabledx"), None);
        assert_eq!(parse_pfctl_info("Status: EnabledEvil"), None);
        assert_eq!(parse_pfctl_info("Status: DisabledEvil"), None);
        assert_eq!(parse_pfctl_info("Status: Disabled\nStatus: Enabled"), None);
        // A verdict naming both actions, and a bidi/control app path, are skipped.
        let apps = "1 :  /Applications/A.app\n     ( Allow and Block incoming connections )\n2 :  /Applications/B\u{202e}gpj.app\n     ( Allow incoming connections )\n3 :  /Applications/C.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "C.app");
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_socketfilterfw_disallow_is_never_allow() {
        let apps = "1 :  /Applications/A.app\n     ( Disallow incoming connections )\n2 :  /Applications/B.app\n     ( Not allowed incoming connections )\n3 :  /Applications/C.app\n     ( Allow incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert!(
            rules.iter().all(|r| r.name == "C.app"),
            "negated verdicts must not become Allow rules: {rules:?}"
        );
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn proof29_macos_snapshot_keeps_pf_warnings_and_disabled_layer_rules_off() {
        let long = "x".repeat(crate::MAX_BACKEND_LINE_BYTES + 10);
        let pf = format!("pass in proto tcp from any to any port 22\n{long}\n");
        let snap = snapshot_from_macos(
            Some("Firewall is disabled. (State = 0)"),
            Some("1 :  /Applications/A.app\n     ( Allow incoming connections )\n"),
            Some(&pf),
            Some("Status: Disabled"),
            vec![],
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert!(
            snap.warnings.iter().any(|w| w.contains("pf")),
            "pf parser warnings must survive: {:?}",
            snap.warnings
        );
        assert!(
            snap.rules.iter().all(|r| !r.enabled),
            "rules from disabled layers are not in effect: {:?}",
            snap.rules
        );
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    #[test]
    fn proof58_netsh_lookalike_profile_heading_not_a_profile() {
        // Only the exact Domain/Private/Public headings are netsh
        // profiles; a lookalike heading must not mint an ON verdict.
        for text in [
            "PublicEvil Profile Settings:\nState ON\n",
            "Foo Profile Settings:\nState ON\n",
            "Privatex Profile Settings:\nState ON\n",
        ] {
            assert!(parse_netsh_profiles(text).is_empty(), "{text:?}");
            assert!(!snapshot_from_netsh(text, None).status.available);
        }
    }

    #[test]
    fn proof58_macos_garbage_sources_not_available() {
        // Sources that were supplied but understood by no parser are
        // unavailable, never a readable-looking snapshot.
        let snap = snapshot_from_macos(
            Some("total garbage"),
            None,
            Some("also garbage\n"),
            Some("nonsense"),
            vec![],
        );
        assert!(!snap.status.available, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, None);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_netsh_policy_unknown_token_and_duplicate_heading() {
        // An unknown policy token is conflicting evidence: the
        // recognised half must not survive as a clean verdict.
        let p = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,Evil,AllowOutbound\n",
        );
        assert_eq!(p[0].default_inbound, None, "{p:?}");
        assert_eq!(p[0].default_outbound, None, "{p:?}");
        // A repeated heading still cannot flip the first verdict.
        let dup = "Private Profile Settings:\nState OFF\nPrivate Profile Settings:\nState ON\n";
        let profiles = parse_netsh_profiles(dup);
        assert_eq!(profiles.len(), 1, "{profiles:?}");
        assert_eq!(profiles[0].state_on, Some(false));
    }

    #[test]
    fn proof74_netsh_rules_not_enabled_when_profiles_off() {
        let snap = snapshot_from_netsh(
            "Public Profile Settings:\nState OFF\nPrivate Profile Settings:\nState OFF\n",
            Some(
                "Rule Name: Web\nEnabled: Yes\nDirection: In\nProfiles: Public\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n",
            ),
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert_eq!(snap.rules.len(), 1);
        assert!(
            !snap.rules[0].enabled,
            "rule in an OFF firewall listed as in effect: {:?}",
            snap.rules[0]
        );
    }

    #[test]
    fn proof74_socketfilterfw_state_boundaries_and_app_identity() {
        // "State = 1.5" is not state 1, and a phrase glued to a
        // preceding word is not the tool's verdict line.
        assert_eq!(parse_socketfilterfw_state("(State = 1.5)"), None);
        assert_eq!(parse_socketfilterfw_state("(State = 1,000)"), None);
        assert_eq!(parse_socketfilterfw_state("xfirewall is enabled."), None);
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        // Full identity-format set, strict numbering, exact
        // parenthesised verdict, and a real app name.
        let apps = "1 :  /Applications/A\u{200b}.app\n     ( Allow incoming connections )\n+2 :  /Applications/B.app\n     ( Allow incoming connections )\n03 :  /Applications/C.app\n     ( Allow incoming connections )\n4 :  /Applications/D.app\n     Allow incoming connections\n5 :  /\n     ( Allow incoming connections )\n6 :  /Applications/E.app\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "E.app");
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_socketfilterfw_row_binding() {
        // Duplicate row numbers, rows beyond the declared total,
        // and a verdict separated from its app row by other output
        // must not mint rules; the well-formed row still parses.
        let apps = "ALF: total number of apps = 2\n\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n1 :  /Applications/Evil.app\n     ( Allow incoming connections )\n3 :  /Applications/Beyond.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\nsome other output\n     ( Block incoming connections )\n";
        let rules = parse_socketfilterfw_apps(apps);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "A.app");
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_netsh_profiles_exact_grammar() {
        // netsh profile sections are exact headings with exact
        // ON/OFF and comma-joined policy tokens. Case-folding a
        // heading/state or trim-repairing a padded policy
        // segment mints an enabled/default-policy verdict from
        // text netsh never emitted.
        let good = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound,AllowOutbound\n",
        );
        assert_eq!(good.len(), 1);
        assert_eq!(good[0].state_on, Some(true));
        assert_eq!(good[0].default_inbound, Some(Action::Block));
        for bad in [
            "public profile settings:\nState ON\n",
            "Public Profile Settings:\nState on\n",
            "Public Profile Settings:\nState\u{a0}ON\n",
            "\u{a0}Public Profile Settings:\nState ON\n",
        ] {
            let p = parse_netsh_profiles(bad);
            assert!(
                p.iter().all(|x| x.state_on != Some(true)),
                "{bad:?} -> {p:?}"
            );
        }
        let padded = parse_netsh_profiles(
            "Public Profile Settings:\nState ON\nFirewall Policy BlockInbound, AllowOutbound\n",
        );
        assert_eq!(padded[0].default_outbound, None, "{padded:?}");
        assert_eq!(padded[0].default_inbound, None, "{padded:?}");
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_macos_state_pfctl_exact_grammar() {
        assert_eq!(
            parse_socketfilterfw_state("Firewall is enabled. (State = 1)"),
            Some(true)
        );
        assert_eq!(parse_pfctl_info("Status: Enabled"), Some(true));
        for bad in [
            "FIREWALL IS ENABLED. (State = 1)",
            "Firewall is enabled. (state = 1)",
            "Firewall is enabled. (State =\u{a0}1)",
            "Firewall is enabled. (State = 1\u{a0})",
            "\u{a0}Firewall is enabled.",
            "Firewall is enabled\u{200b}.",
            "Firewall  is  enabled.",
        ] {
            assert_eq!(parse_socketfilterfw_state(bad), None, "{bad:?}");
        }
        for bad in [
            "Status: enabled",
            "Status:\u{a0}Enabled",
            "Status:Enabled",
            "\u{a0}Status: Enabled",
            "Status: Enabled\u{200b}evil",
            "Status: Enabled\u{a0}for 3 days",
            "status: Enabled",
        ] {
            assert_eq!(parse_pfctl_info(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn proof177_socketfilterfw_padding_and_duplicate_app() {
        let good = "ALF: total number of apps = 1\n\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n";
        assert_eq!(parse_socketfilterfw_apps(good).len(), 1);
        for bad in [
            "ALF: total number of apps =\u{a0}1\n1 :  /Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n\u{a0}1 :  /Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :\t/Applications/A.app\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\u{a0}\n     ( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\n\t( Allow incoming connections )\n",
            "ALF: total number of apps = 1\n1 :  /Applications/A.app\n     ( allow incoming connections )\n",
        ] {
            assert!(parse_socketfilterfw_apps(bad).is_empty(), "{bad:?}");
        }
        // Same app with differing verdicts is ambiguous: neither
        // copy may stand. Identical copies collapse to one.
        let conflict = "1 :  /Applications/B.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\n     ( Block incoming connections )\n3 :  /Applications/C.app\n     ( Allow incoming connections )\n";
        let rules = parse_socketfilterfw_apps(conflict);
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "C.app");
        let identical = "1 :  /Applications/B.app\n     ( Allow incoming connections )\n2 :  /Applications/B.app\n     ( Allow incoming connections )\n";
        assert_eq!(parse_socketfilterfw_apps(identical).len(), 1);
    }
}
