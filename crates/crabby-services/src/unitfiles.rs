//! Offline systemd unit-file enumeration: when `systemctl` cannot
//! talk to a running systemd (container, rescue shell, offline root),
//! services are still discoverable from the unit files on disk.
//! State is honestly `Unknown` from files alone; the only runtime
//! evidence used is a unique `/proc` cmdline match against the
//! unit's `ExecStart` binary, labelled `proc-match` so nobody
//! mistakes it for systemd-reported state.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::bundle::sanitize_text;
use crate::{Backend, Service, ServiceDetail, ServiceState, Startup};

pub(crate) const MAX_UNIT_FILE_BYTES: u64 = 256 * 1024;
const MAX_UNITS: usize = 4096;
const MAX_DEPS: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitFile {
    pub id: String,
    pub path: String,
    pub description: String,
    pub exec_start: String,
    pub user: String,
    pub service_type: String,
    pub restart: String,
    pub wanted_by: Vec<String>,
    pub requires: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
    pub masked: bool,
    pub has_install: bool,
    pub enabled_link: bool,
    /// [Socket] ListenStream/ListenDatagram/ListenSequentialPacket
    /// values, prefixed with their directive (`stream:/run/x.sock`).
    pub socket_listen: Vec<String>,
    pub socket_accept: Option<bool>,
    /// Unit a socket/timer/path triggers (`Service=`/`Unit=`), or
    /// the same-stem `.service` systemd would use by default.
    pub triggered_unit: String,
    pub timer_on_calendar: Vec<String>,
    /// Monotonic timer directives: (directive, timespan text).
    pub timer_monotonic: Vec<(String, String)>,
    pub timer_persistent: bool,
    /// [Path] triggers: (directive, path).
    pub path_triggers: Vec<(String, String)>,
    pub also: Vec<String>,
    /// [Install] Alias= names this unit can be enabled as.
    pub aliases: Vec<String>,
}

impl UnitFile {
    pub fn kind(&self) -> crate::units::UnitKind {
        crate::units::parse_unit_name(&self.id)
            .map(|n| n.kind)
            .unwrap_or(crate::units::UnitKind::Unknown)
    }
    /// Human summary of what activates this unit, for socket/timer/
    /// path units; empty for plain services.
    pub fn activation_summary(&self) -> String {
        use crate::units::UnitKind;
        match self.kind() {
            UnitKind::Socket => format!(
                "listens on {} -> {}",
                if self.socket_listen.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.socket_listen.join(", ")
                },
                self.triggered_unit
            ),
            UnitKind::Timer => {
                let mut when: Vec<String> = self
                    .timer_on_calendar
                    .iter()
                    .map(|c| format!("OnCalendar={c}"))
                    .collect();
                when.extend(self.timer_monotonic.iter().map(|(k, v)| format!("{k}={v}")));
                format!(
                    "{} -> {}{}",
                    if when.is_empty() {
                        "no schedule configured".to_string()
                    } else {
                        when.join(", ")
                    },
                    self.triggered_unit,
                    if self.timer_persistent {
                        " (persistent)"
                    } else {
                        ""
                    }
                )
            }
            UnitKind::Path => format!(
                "watches {} -> {}",
                if self.path_triggers.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.path_triggers
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                self.triggered_unit
            ),
            _ => String::new(),
        }
    }
    pub fn startup(&self) -> Startup {
        if self.masked {
            Startup::Masked
        } else if self.enabled_link {
            Startup::Enabled
        } else if self.has_install
            && (!self.wanted_by.is_empty() || !self.also.is_empty() || !self.aliases.is_empty())
        {
            // An [Install] section with no WantedBy/Also/Alias
            // (or one reset to empty) cannot be enabled: static,
            // not disabled.
            Startup::Disabled
        } else {
            Startup::Static
        }
    }
    pub fn to_service(&self) -> Service {
        let mut s = Service::new(&self.id, Backend::Systemd);
        s.description = self.description.clone();
        s.state = if self.masked {
            ServiceState::Stopped
        } else {
            ServiceState::Unknown
        };
        s.startup = self.startup();
        s.load_state = if self.masked { "masked" } else { "unit-file" }.into();
        s.active_state = "unknown".into();
        s.sub_state = "offline".into();
        s
    }
    pub fn to_detail(&self) -> ServiceDetail {
        ServiceDetail {
            id: self.id.clone(),
            description: self.description.clone(),
            load_state: if self.masked { "masked" } else { "unit-file" }.into(),
            active_state: "unknown".into(),
            sub_state: "offline".into(),
            unit_file_state: self.startup().label().to_ascii_lowercase(),
            exec_start: self.exec_start.clone(),
            fragment_path: self.path.clone(),
            user: self.user.clone(),
            requires: self.requires.clone(),
            wants: self.wants.clone(),
            after: self.after.clone(),
            before: self.before.clone(),
            conflicts: self.conflicts.clone(),
            ..Default::default()
        }
    }
}

fn split_list(v: &str) -> Vec<String> {
    // Dependency names must be plausible unit ids: `..`, `.`, `@`,
    // `:` alone passed the old character filter and entered the
    // graph as phantom dependencies. De-duplicated as well.
    let mut seen: HashSet<&str> = HashSet::new();
    // ASCII space/tab are systemd's separators; an NBSP-joined
    // token is one invalid name and mints no dependencies.
    v.split([' ', '\t'])
        .filter(|s| s.contains('.') && crate::validate_service_id(s).is_ok() && seen.insert(s))
        .take(MAX_DEPS)
        .map(str::to_string)
        .collect()
}

/// Redact credential-looking ExecStart arguments before display:
/// unit files routinely carry `--password=...` / `--token ...`.
/// Environment= lines are never parsed at all.
pub(crate) fn redact_exec(exec: &str) -> String {
    const KEYS: [&str; 17] = [
        "password",
        "passwd",
        "token",
        "secret",
        "api-key",
        "api_key",
        "apikey",
        "auth",
        "credential",
        "private-key",
        "private_key",
        "passphrase",
        "pwd",
        "pass",
        "access-key",
        "session",
        "cookie",
    ];
    let mut out: Vec<String> = Vec::new();
    let mut redact_next = false;
    // A quoted credential containing spaces splits into several
    // whitespace args: keep redacting until the closing quote.
    let mut redact_quote: Option<char> = None;
    for arg in exec.split([' ', '\t']).filter(|a| !a.is_empty()) {
        if redact_next {
            if let Some(q) = redact_quote {
                out.push("[redacted]".into());
                if arg.contains(q) {
                    redact_quote = None;
                    redact_next = false;
                }
                continue;
            }
            if let Some(q) = arg.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                out.push("[redacted]".into());
                if arg.len() < 2 || !arg[1..].contains(q) {
                    redact_quote = Some(q);
                } else {
                    redact_next = false;
                }
                continue;
            }
            // `Authorization: Bearer <token>`: the scheme word is
            // not the credential; keep waiting for the token.
            if arg.eq_ignore_ascii_case("bearer") || arg.eq_ignore_ascii_case("basic") {
                out.push(arg.to_string());
            } else {
                out.push("[redacted]".into());
                redact_next = false;
            }
            continue;
        }
        // `Authorization: Bearer <token>` and URL userinfo
        // (`scheme://user:pass@host`) carry credentials without a
        // key=value shape.
        if arg.eq_ignore_ascii_case("bearer") || arg.eq_ignore_ascii_case("basic") {
            out.push(arg.to_string());
            redact_next = true;
            continue;
        }
        if let Some((scheme, rest)) = arg.split_once("://") {
            if let Some((userinfo, host)) = rest.split_once('@') {
                // user:pass or a bare token as userinfo: either
                // way the userinfo is credential material.
                if !userinfo.is_empty() {
                    out.push(format!("{scheme}://[redacted]@{host}"));
                    continue;
                }
            }
        }
        // Fold the key side for credential detection: fullwidth
        // letters, combining marks and format chars between
        // letters (`tok\u{200b}en=`, `pass\u{301}word=`) must
        // not slip a credential past redaction.
        let lower: String = arg
            .chars()
            .filter_map(|c| {
                if crate::bundle::is_format_char(c)
                    || matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
                        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
                        | '\u{fe20}'..='\u{fe2f}')
                {
                    None
                } else if ('\u{ff21}'..='\u{ff3a}').contains(&c) {
                    Some(char::from_u32(c as u32 - 0xff21 + 0x61).unwrap_or(c))
                } else if ('\u{ff41}'..='\u{ff5a}').contains(&c) {
                    Some(char::from_u32(c as u32 - 0xff41 + 0x61).unwrap_or(c))
                } else if ('\u{ff10}'..='\u{ff19}').contains(&c) {
                    Some(char::from_u32(c as u32 - 0xff10 + 0x30).unwrap_or(c))
                } else {
                    Some(c.to_ascii_lowercase())
                }
            })
            .collect();
        // Normalise the key side: strip option dashes and JSON /
        // quoting punctuation so `{"password":`, `--client_secret`
        // and `X-Api-Key:` are recognised, not just `--password=`.
        let norm = |k: &str| {
            k.trim_start_matches(['-', '{', '"', '\''])
                .trim_end_matches(['"', '\''])
                .to_string()
        };
        // Segment-wise: `?token=`, `;password=` and
        // `https://host/x?token=` carry the key after URL /
        // punctuation separators, not at the arg start.
        let is_cred = |k: &str| {
            k.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                .any(|seg| {
                    let seg = norm(seg);
                    !seg.is_empty() && KEYS.iter().any(|s| seg.contains(s))
                })
        };
        if let Some((k, v)) = lower.split_once('=') {
            if is_cred(k) {
                out.push(format!(
                    "{}=[redacted]",
                    &arg[..arg.len() - arg.split_once('=').unwrap().1.len() - 1]
                ));
                // `--password="two words"`: the tail arg is
                // still credential until the closing quote.
                if let Some(q) = v.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                    if v.len() < 2 || !v[1..].contains(q) {
                        redact_next = true;
                        redact_quote = Some(q);
                    }
                }
                continue;
            }
        } else if let Some((k, v)) = lower.split_once(':') {
            // Colon forms: `Password: value`, `--password:value`,
            // `X-Api-Key:value`, JSON `"password": "value"`.
            if is_cred(k) {
                if v.is_empty() {
                    redact_next = true;
                    out.push(arg.to_string());
                } else {
                    let cut = arg.len() - arg.split_once(':').unwrap().1.len();
                    out.push(format!("{}[redacted]", &arg[..cut]));
                }
                continue;
            }
        } else if is_cred(&lower) {
            // Space form, including underscore-suffixed keys such
            // as --client_secret / --access_token.
            redact_next = true;
        }
        out.push(arg.to_string());
    }
    sanitize_text(&out.join(" "), 512)
}

/// Strip a valid systemd ExecStart prefix run, or `None` for a
/// duplicated / mutually-exclusive run systemd refuses. Each of
/// `-`, `:`, `+`, `@` may appear once, `!`/`!!` counts as one
/// category, and `+` cannot combine with `!` (verified against
/// systemd-analyze).
fn strip_exec_prefixes(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let mut seen = [false; 5]; // - : + @ !
    let mut i = 0;
    while i < bytes.len() {
        let slot = match bytes[i] {
            b'-' => 0,
            b':' => 1,
            b'+' => 2,
            b'@' => 3,
            b'!' => 4,
            _ => break,
        };
        if seen[slot] {
            return None;
        }
        seen[slot] = true;
        i += 1;
        if slot == 4 && bytes.get(i) == Some(&b'!') {
            i += 1; // !! is one category, a third ! is refused above
        }
    }
    if seen[2] && seen[4] {
        return None;
    }
    Some(&value[i..])
}

/// Full systemd boolean set (parse_boolean): 1/yes/y/true/t/on and
/// 0/no/n/false/f/off, case-insensitive. Missing on/off/y/n/t/f
/// left the previous verdict standing for a real assignment.
fn systemd_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Identity/config value judged whole: a format/control char
/// (or, for single-token fields, whitespace) refuses the value
/// instead of sanitizing it into a clean identity — `Type=
/// oneshot\u{200b}` must not mint `oneshot`.
fn clean_identity(value: &str, cap: usize, allow_space: bool) -> Option<String> {
    if value.chars().any(|c| {
        (c.is_control() && c != '\t')
            || crate::bundle::is_format_char(c)
            || (!allow_space && c.is_whitespace())
    }) {
        return None;
    }
    Some(sanitize_text(value, cap))
}

/// Parse one `.service` unit file. Repeated list keys accumulate
/// (systemd semantics); an empty assignment resets the list;
/// `ExecStart=` empty resets, otherwise the last wins for display.
/// Continuation lines (`\` at EOL) and comments are handled.
pub fn parse_unit_file(id: &str, path: &str, text: &str) -> UnitFile {
    let mut u = UnitFile {
        id: sanitize_text(id, 255),
        path: sanitize_text(path, 1024),
        ..Default::default()
    };
    // Oversized unit text is refused whole: parsing a truncated
    // prefix could keep an ExecStart whose later directives (or
    // reset) were cut off, and mark a refused unit Running.
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        return u;
    }
    // CRLF files: `\\\r\n` is a continuation too. Joining only
    // `\\\n` left the next line to be parsed as its own directive
    // (a continuation line naming ExecStart= would inject one).
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut section = String::new();
    let mut exec_start_count = 0usize;
    let mut exec_start_invalid = false;
    for raw in joined.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            if section == "Install" {
                u.has_install = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let list_slot = match (section.as_str(), key) {
            ("Unit", "Requires") => Some(&mut u.requires),
            ("Unit", "Wants") => Some(&mut u.wants),
            ("Unit", "After") => Some(&mut u.after),
            ("Unit", "Before") => Some(&mut u.before),
            ("Unit", "Conflicts") => Some(&mut u.conflicts),
            ("Install", "WantedBy") => Some(&mut u.wanted_by),
            ("Install", "Also") => Some(&mut u.also),
            ("Install", "Alias") => Some(&mut u.aliases),
            _ => None,
        };
        if let Some(slot) = list_slot {
            if value.is_empty() {
                slot.clear();
            } else {
                let room = MAX_DEPS.saturating_sub(slot.len());
                let existing: HashSet<String> = slot.iter().cloned().collect();
                slot.extend(
                    split_list(value)
                        .into_iter()
                        .filter(|d| !existing.contains(d))
                        .take(room),
                );
            }
            continue;
        }
        match (section.as_str(), key) {
            ("Unit", "Description") => u.description = sanitize_text(value, 300),
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    exec_start_count = 0;
                    exec_start_invalid = false;
                    u.exec_start.clear();
                } else {
                    exec_start_count += 1;
                    // systemd prefix grammar: each of - : + @ once,
                    // ! or !! once, + and ! mutually exclusive.
                    // Stripping every prefix char minted a runnable
                    // binary for units systemd refuses (--, @@, !+).
                    match strip_exec_prefixes(value) {
                        Some(rest)
                            if !exec_start_invalid
                                && !value.chars().any(|c| {
                                    (c.is_control() && c != '\t')
                                        || crate::bundle::is_format_char(c)
                                }) =>
                        {
                            u.exec_start = redact_exec(rest);
                        }
                        _ => {
                            exec_start_invalid = true;
                            u.exec_start.clear();
                        }
                    }
                }
            }
            ("Service", "User") => u.user = clean_identity(value, 64, false).unwrap_or_default(),
            ("Service", "Type") => {
                u.service_type = clean_identity(value, 64, false).unwrap_or_default()
            }
            ("Service", "Restart") => {
                u.restart = clean_identity(value, 64, false).unwrap_or_default()
            }
            ("Socket", "ListenStream")
            | ("Socket", "ListenDatagram")
            | ("Socket", "ListenSequentialPacket") => {
                if value.is_empty() {
                    // Empty resets only this directive's list:
                    // ListenStream= must not clear datagram listens.
                    let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                    u.socket_listen
                        .retain(|l| !l.starts_with(&format!("{kind}:")));
                } else if u.socket_listen.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, false) {
                        let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                        u.socket_listen.push(format!("{kind}:{v}"));
                    }
                }
            }
            ("Socket", "Accept") => {
                // An invalid boolean is ignored by systemd; it
                // must not erase a previously parsed value.
                if let Some(b) = systemd_bool(value) {
                    u.socket_accept = Some(b);
                }
            }
            ("Socket", "Service") | ("Timer", "Unit") | ("Path", "Unit") => {
                if value.is_empty() {
                    // Empty resets to the same-stem default below.
                    u.triggered_unit.clear();
                } else if crate::validate_service_id(value).is_ok() {
                    u.triggered_unit = value.to_string();
                }
            }
            ("Timer", "OnCalendar") => {
                if value.is_empty() {
                    u.timer_on_calendar.clear();
                } else if u.timer_on_calendar.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, true) {
                        u.timer_on_calendar.push(v);
                    }
                }
            }
            ("Timer", "OnActiveSec")
            | ("Timer", "OnBootSec")
            | ("Timer", "OnStartupSec")
            | ("Timer", "OnUnitActiveSec")
            | ("Timer", "OnUnitInactiveSec") => {
                if value.is_empty() {
                    u.timer_monotonic.retain(|(k, _)| k != key);
                } else if u.timer_monotonic.len() < 64 {
                    if let Some(v) = clean_identity(value, 128, true) {
                        u.timer_monotonic.push((key.to_string(), v));
                    }
                }
            }
            ("Timer", "Persistent") => {
                // Invalid boolean ignored, previous value kept.
                if let Some(b) = systemd_bool(value) {
                    u.timer_persistent = b;
                }
            }
            ("Path", "PathExists")
            | ("Path", "PathExistsGlob")
            | ("Path", "PathChanged")
            | ("Path", "PathModified")
            | ("Path", "DirectoryNotEmpty") => {
                if value.is_empty() {
                    u.path_triggers.retain(|(k, _)| k != key);
                } else if u.path_triggers.len() < 64 {
                    if let Some(v) = clean_identity(value, 512, true) {
                        u.path_triggers.push((key.to_string(), v));
                    }
                }
            }
            _ => {}
        }
    }
    // Multiple ExecStart= is invalid unless Type=oneshot; systemd
    // refuses such a unit. Keeping the last one would let proc
    // evidence mark a refused unit Running off the wrong binary.
    if exec_start_invalid || (exec_start_count > 1 && u.service_type != "oneshot") {
        u.exec_start.clear();
    }
    if u.triggered_unit.is_empty() {
        if let Ok(name) = crate::units::parse_unit_name(id) {
            if matches!(
                name.kind,
                crate::units::UnitKind::Socket
                    | crate::units::UnitKind::Timer
                    | crate::units::UnitKind::Path
            ) {
                // systemd default: same stem, .service suffix. For a
                // template socket foo@.socket the service is the
                // per-connection instance foo@<n>.service.
                u.triggered_unit = format!("{}.service", name.stem);
            }
        }
    }
    u
}

pub const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Open + fstat + take(cap+1) bounded read of a unit file.
/// Symlinks to regular files are followed (unit dirs use them);
/// the opened file itself must be regular and within the cap.
fn read_unit_file_bounded(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > MAX_UNIT_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_UNIT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_UNIT_FILE_BYTES {
        return None;
    }
    Some(buf)
}

/// Enumerate `.service` files in `dirs` (earlier = higher precedence,
/// first definition wins, matching systemd). Masked units (symlink
/// to /dev/null) and enablement links (`*.wants/` symlinks) are
/// recognised. Template units (`foo@.service`) are skipped: they are
/// not runnable instances.
pub fn enumerate_unit_files_in(dirs: &[PathBuf]) -> Vec<UnitFile> {
    enumerate_unit_files_in_kinds(dirs, false)
}

/// Like [`enumerate_unit_files_in`], covering `.service`, `.socket`,
/// `.timer` and `.path` files and template *instances*
/// (`foo@bar.service`). Bare templates (`foo@.service`) are included
/// only when `include_templates` is set; they are not runnable.
pub fn enumerate_unit_files_in_kinds(dirs: &[PathBuf], include_templates: bool) -> Vec<UnitFile> {
    // Total scan budget across all dirs (incl. .wants inners): a
    // tree of thousands of .wants dirs must not multiply the work.
    let mut scanned = 0usize;
    let mut enabled: HashSet<String> = HashSet::new();
    for dir in dirs.iter().take(64) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten().take(MAX_UNITS) {
                scanned += 1;
                if scanned > MAX_UNITS * 4 {
                    break;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".wants") || name.ends_with(".requires") {
                    if let Ok(inner) = std::fs::read_dir(e.path()) {
                        for link in inner.flatten().take(MAX_UNITS) {
                            scanned += 1;
                            if scanned > MAX_UNITS * 4 {
                                break;
                            }
                            if enabled.len() < MAX_UNITS {
                                enabled.insert(link.file_name().to_string_lossy().into_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    let mut seen: HashMap<String, UnitFile> = HashMap::new();
    for dir in dirs.iter().take(64) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().take(MAX_UNITS).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let parsed_kind = crate::units::parse_unit_name(&name).ok();
            if !parsed_kind
                .as_ref()
                .is_some_and(|n| n.kind.is_parsed_file_kind())
                || (parsed_kind.as_ref().is_some_and(|n| n.is_template) && !include_templates)
                || seen.contains_key(&name)
                || seen.len() >= MAX_UNITS
                || crate::validate_service_id(&name).is_err()
            {
                continue;
            }
            let path = e.path();
            let masked = std::fs::read_link(&path)
                .map(|t| t == Path::new("/dev/null"))
                .unwrap_or(false);
            let mut u = if masked {
                UnitFile {
                    id: name.clone(),
                    path: path.display().to_string(),
                    masked: true,
                    ..Default::default()
                }
            } else {
                // Bounded regular-file read only: open nonblocking,
                // fstat the opened file, then take(cap+1) so a
                // FIFO/device/huge or swapped file cannot block or
                // exhaust memory (no stat-then-read race).
                match read_unit_file_bounded(&path) {
                    Some(bytes) => parse_unit_file(
                        &name,
                        &path.display().to_string(),
                        &String::from_utf8_lossy(&bytes),
                    ),
                    None => continue,
                }
            };
            u.enabled_link = enabled.contains(&name);
            seen.insert(name, u);
        }
    }
    let mut out: Vec<UnitFile> = seen.into_values().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn enumerate_unit_files() -> Vec<UnitFile> {
    enumerate_unit_files_in(&UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>())
}

/// argv from a `/proc/<pid>/cmdline` blob (NUL-separated).
pub fn parse_proc_cmdline(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .split(|b| *b == 0)
        .enumerate()
        // An empty argv[0] is preserved (it is evidence of no
        // argv0, and must not shift argv[1] into its place);
        // later empty fields are terminator padding here.
        .filter(|(i, p)| *i == 0 || !p.is_empty())
        .take(64)
        .map(|(_, p)| {
            // An oversized arg is blanked, not truncated: a cut
            // argv[0] must not become proc evidence, and the
            // lossy conversion must not allocate the whole arg.
            // The cap matches the sanitize cap, so no arg is
            // silently shortened into a different path.
            if p.len() > 512 {
                String::new()
            } else {
                sanitize_text(&String::from_utf8_lossy(p), 512)
            }
        })
        .collect()
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Apply /proc evidence: a service is marked Running with a main PID
/// only when exactly one process's argv[0] basename equals the
/// ExecStart binary basename and no other unit claims the same
/// binary. Ambiguity leaves state Unknown — never a guess.
pub fn apply_proc_evidence(
    services: &mut [Service],
    units: &[UnitFile],
    procs: &[(u32, Vec<String>)],
) -> usize {
    // Linear maps, not per-service scans of units/procs (quadratic
    // on a full unit set). Duplicate service ids: only the first
    // is marked, so one PID is never claimed by two rows.
    let mut binary_owners: HashMap<String, usize> = HashMap::new();
    let mut unit_by_id: HashMap<&str, &UnitFile> = HashMap::new();
    for u in units {
        // Duplicate unit definitions: first wins, and the copy
        // must not make the binary look claimed by two units.
        if unit_by_id.contains_key(u.id.as_str()) {
            continue;
        }
        unit_by_id.insert(u.id.as_str(), u);
        if u.masked {
            continue;
        }
        if let Some(bin) = u.exec_start.split_whitespace().next() {
            // systemd ExecStart binaries are absolute paths; a
            // relative name is not runnable evidence.
            if bin.starts_with('/') && !basename(bin).is_empty() {
                *binary_owners.entry(basename(bin).to_string()).or_default() += 1;
            }
        }
    }
    // basename -> distinct (pid, argv0) evidence.
    let mut proc_hits: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    for (pid, argv) in procs.iter().take(8192) {
        // PID 0 is the kernel/idle, never a service main pid.
        if *pid == 0 {
            continue;
        }
        if let Some(a) = argv.first() {
            if basename(a).is_empty() {
                continue;
            }
            let hits = proc_hits.entry(basename(a).to_string()).or_default();
            // Duplicate evidence for the same pid is one process.
            if hits.len() < 64 && !hits.iter().any(|(p, _)| p == pid) {
                hits.push((*pid, a.clone()));
            }
        }
    }
    let mut matched = 0;
    let mut seen_ids: HashSet<String> = HashSet::new();
    for svc in services.iter_mut() {
        if !seen_ids.insert(svc.id.clone()) {
            continue;
        }
        // A masked unit/service cannot be running, whatever a
        // same-named process is doing.
        if svc.startup == Startup::Masked {
            continue;
        }
        let Some(u) = unit_by_id.get(svc.id.as_str()) else {
            continue;
        };
        if u.masked {
            continue;
        }
        let Some(bin) = u.exec_start.split_whitespace().next() else {
            continue;
        };
        let base = basename(bin);
        if !bin.starts_with('/')
            || base.is_empty()
            || binary_owners.get(base).copied().unwrap_or(0) != 1
        {
            continue;
        }
        if let Some(hits) = proc_hits.get(base) {
            // Path-compatible evidence only: argv0 is either the
            // exact ExecStart path or a bare name (the common
            // daemon spelling). A same-basename binary at a
            // different absolute path is evidence against, not
            // for, this unit running.
            let compatible: Vec<u32> = hits
                .iter()
                .filter(|(_, argv0)| argv0 == bin || !argv0.contains('/'))
                .map(|(pid, _)| *pid)
                .collect();
            if compatible.len() == 1 {
                svc.state = ServiceState::Running;
                svc.main_pid = Some(compatible[0]);
                svc.active_state = "active".into();
                svc.sub_state = "proc-match".into();
                matched += 1;
            }
        }
    }
    matched
}

/// A `/proc` entry name is a pid only in canonical spelling:
/// `+123`/`0123`/`0` are not entries the kernel creates, and
/// accepting them lets a planted directory mint Running evidence.
fn proc_pid_from_name(name: &str) -> Option<u32> {
    crate::parse_canonical_u64(name)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p != 0 && *p <= i32::MAX as u32)
}

pub fn read_proc_cmdlines() -> Vec<(u32, Vec<String>)> {
    // Total byte budget across all cmdlines, not just per-file.
    const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
    let mut total = 0usize;
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten().take(8192) {
            if total >= MAX_TOTAL_BYTES {
                break;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(pid) = proc_pid_from_name(&name) {
                use std::io::Read;
                let bytes = std::fs::File::open(e.path().join("cmdline")).and_then(|mut f| {
                    let mut b = Vec::new();
                    f.by_ref().take(64 * 1024).read_to_end(&mut b).map(|_| b)
                });
                if let Ok(bytes) = bytes {
                    total = total.saturating_add(bytes.len());
                    let argv = parse_proc_cmdline(&bytes);
                    if !argv.is_empty() {
                        out.push((pid, argv));
                    }
                }
            }
        }
    }
    out
}

/// Offline discovery: unit files + /proc evidence. Returns services
/// and a source note; empty when no unit files exist.
pub fn discover_offline() -> (Vec<Service>, String) {
    let units = enumerate_unit_files();
    if units.is_empty() {
        return (Vec::new(), String::new());
    }
    let mut services: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
    let matched = apply_proc_evidence(&mut services, &units, &read_proc_cmdlines());
    crate::sort_services(&mut services);
    let note = format!(
        "systemctl unavailable; {} unit files on disk, state unknown except {matched} unique /proc process matches",
        units.len()
    );
    (services, note)
}

pub fn unit_file_detail(id: &str) -> Option<ServiceDetail> {
    enumerate_unit_files()
        .iter()
        .find(|u| u.id == id)
        .map(UnitFile::to_detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "[Unit]\nDescription=OpenSSH server\nAfter=network.target auditd.service\nRequires=sshd-keygen.service\nWants=network-online.target\nConflicts=shutdown.target\n\n[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D\nUser=root\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n";

    #[test]
    fn parses_unit_file_sections_and_deps() {
        let u = parse_unit_file("sshd.service", "/usr/lib/systemd/system/sshd.service", SSHD);
        assert_eq!(u.description, "OpenSSH server");
        assert_eq!(u.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(u.after, vec!["network.target", "auditd.service"]);
        assert_eq!(u.requires, vec!["sshd-keygen.service"]);
        assert_eq!(u.conflicts, vec!["shutdown.target"]);
        assert_eq!(u.wanted_by, vec!["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        assert_eq!(u.to_service().state, ServiceState::Unknown);
    }

    #[test]
    fn list_reset_and_continuation() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=a.target \\\n b.target\nAfter=\nAfter=c.target\n[Service]\nExecStart=-/bin/true\n",
        );
        assert_eq!(u.after, vec!["c.target"]);
        assert_eq!(u.exec_start, "/bin/true");
        assert_eq!(u.startup(), Startup::Static);
    }

    #[test]
    fn enumerate_precedence_masked_enabled() {
        let base = std::env::temp_dir().join(format!("crabby-svc-test-{}", std::process::id()));
        let etc = base.join("etc");
        let lib = base.join("lib");
        std::fs::create_dir_all(etc.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            etc.join("a.service"),
            "[Unit]\nDescription=etc wins\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::fs::write(lib.join("a.service"), "[Unit]\nDescription=lib loses\n").unwrap();
        std::fs::write(lib.join("b.service"), "[Unit]\nDescription=B\n").unwrap();
        std::fs::write(lib.join("tpl@.service"), "[Unit]\nDescription=T\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/null", etc.join("masked.service")).unwrap();
            std::os::unix::fs::symlink(
                etc.join("a.service"),
                etc.join("multi-user.target.wants/a.service"),
            )
            .unwrap();
        }
        // Enablement is recognised by the entry's presence in
        // the `.wants` directory; on non-Unix hosts (no
        // unprivileged symlinks) a plain file stands in for the
        // link so the same enumeration logic is exercised.
        #[cfg(not(unix))]
        std::fs::write(etc.join("multi-user.target.wants/a.service"), "").unwrap();
        let units = enumerate_unit_files_in(&[etc.clone(), lib.clone()]);
        let a = units.iter().find(|u| u.id == "a.service").unwrap();
        assert_eq!(a.description, "etc wins");
        assert_eq!(a.startup(), Startup::Enabled);
        assert!(units.iter().all(|u| !u.id.contains('@')));
        #[cfg(unix)]
        {
            let m = units.iter().find(|u| u.id == "masked.service").unwrap();
            assert_eq!(m.startup(), Startup::Masked);
            assert_eq!(m.to_service().state, ServiceState::Stopped);
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn proc_evidence_unique_only() {
        let units = vec![
            parse_unit_file("sshd.service", "/x", SSHD),
            parse_unit_file(
                "other.service",
                "/y",
                "[Service]\nExecStart=/usr/sbin/sshd -D\n",
            ),
            parse_unit_file(
                "cron.service",
                "/z",
                "[Service]\nExecStart=/usr/sbin/crond -n\n",
            ),
        ];
        let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
        let procs = vec![
            (100, vec!["/usr/sbin/sshd".into(), "-D".into()]),
            (200, vec!["crond".into()]),
            (201, vec!["crond".into()]),
        ];
        // sshd binary claimed by two units; crond has two processes.
        assert_eq!(apply_proc_evidence(&mut svcs, &units, &procs), 0);
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
        let units2 = vec![units[0].clone()];
        let mut svcs2 = vec![units2[0].to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs2, &units2, &procs[..1]), 1);
        assert_eq!(svcs2[0].state, ServiceState::Running);
        assert_eq!(svcs2[0].main_pid, Some(100));
        assert_eq!(svcs2[0].sub_state, "proc-match");
    }

    #[test]
    fn hostile_unit_file_sanitised_and_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=evil\u{202e}name\nAfter=ok.target bad;rm ../../etc\n[Service]\nExecStart=/bin/app --password=hunter2 --token abc123 --port 8080\nEnvironment=SECRET=leak\n",
        );
        assert!(!u.description.contains('\u{202e}'));
        assert_eq!(u.after, vec!["ok.target"]);
        assert!(!u.exec_start.contains("hunter2") && !u.exec_start.contains("abc123"));
        assert!(u.exec_start.contains("--port 8080"));
        assert!(!format!("{u:?}").contains("leak"));
    }

    #[test]
    fn socket_timer_path_units_parse() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Unit]\nDescription=App socket\n[Socket]\nListenStream=/run/app.sock\nListenDatagram=127.0.0.1:5353\nAccept=yes\n[Install]\nWantedBy=sockets.target\n",
        );
        assert_eq!(
            sock.socket_listen,
            vec!["stream:/run/app.sock", "datagram:127.0.0.1:5353"]
        );
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service", "same-stem default");
        assert!(sock.activation_summary().contains("app.service"));

        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nOnCalendar=daily\nOnBootSec=15min\nPersistent=true\nUnit=backup-full.service\n[Install]\nWantedBy=timers.target\nAlso=backup.service\n",
        );
        assert_eq!(timer.timer_on_calendar, vec!["daily"]);
        assert_eq!(
            timer.timer_monotonic,
            vec![("OnBootSec".to_string(), "15min".to_string())]
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup-full.service");
        assert_eq!(timer.also, vec!["backup.service"]);

        let path = parse_unit_file(
            "inbox.path",
            "/x",
            "[Path]\nPathChanged=/srv/inbox\nDirectoryNotEmpty=/srv/queue\n",
        );
        assert_eq!(path.path_triggers.len(), 2);
        assert_eq!(path.triggered_unit, "inbox.service");

        // Hostile triggered-unit values are refused, default kept.
        let evil = parse_unit_file("x.timer", "/x", "[Timer]\nUnit=../../etc/passwd\n");
        assert_eq!(evil.triggered_unit, "x.service");
    }

    #[test]
    fn enumerate_kinds_instances_and_templates() {
        let base = std::env::temp_dir().join(format!("crabby-svc-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (name, body) in [
            ("a.service", "[Service]\nExecStart=/bin/true\n"),
            ("a.socket", "[Socket]\nListenStream=/run/a.sock\n"),
            ("a.timer", "[Timer]\nOnCalendar=daily\n"),
            (
                "worker@queue1.service",
                "[Service]\nExecStart=/bin/worker\n",
            ),
            ("worker@.service", "[Service]\nExecStart=/bin/worker %i\n"),
            ("notes.txt", "ignore me"),
        ] {
            std::fs::write(base.join(name), body).unwrap();
        }
        let units = enumerate_unit_files_in(&[base.clone()]);
        let ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
        assert!(ids.contains(&"a.socket") && ids.contains(&"a.timer"));
        assert!(
            ids.contains(&"worker@queue1.service"),
            "instances listed: {ids:?}"
        );
        assert!(!ids.contains(&"worker@.service"), "bare template hidden");
        assert!(!ids.contains(&"notes.txt"));
        let with_tpl = enumerate_unit_files_in_kinds(&[base.clone()], true);
        assert!(with_tpl.iter().any(|u| u.id == "worker@.service"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn hostile_crlf_continuation_dup_execstart_and_redaction() {
        let u = parse_unit_file("x.service", "/x", "[Unit]\r\nAfter=a.target \\\r\nExecStart=/bin/evil\r\n[Service]\r\nExecStart=/bin/true\r\n");
        assert_eq!(
            u.after,
            vec!["a.target"],
            "CRLF continuation must join, not inject"
        );
        assert_eq!(u.exec_start, "/bin/true");
        let dup = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=simple\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(
            dup.exec_start.is_empty(),
            "duplicate ExecStart (non-oneshot) is invalid, got {:?}",
            dup.exec_start
        );
        let one = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(!one.exec_start.is_empty());
        let deps = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=.. . @ : ok.target ok.target\n",
        );
        assert_eq!(deps.after, vec!["ok.target"]);
        let red = redact_exec("/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x");
        for s in ["sekrit", "sekrit2", "sekrit3", "sekrit4"] {
            assert!(!red.contains(s), "{s} in {red}");
        }
    }

    #[test]
    fn proc_cmdline_parse() {
        assert_eq!(parse_proc_cmdline(b"/bin/x\0-a\0\0"), vec!["/bin/x", "-a"]);
        assert!(parse_proc_cmdline(b"").is_empty());
    }

    #[test]
    fn proof5_redact_credential_forms() {
        for exec in [
            "/bin/app --client_secret sekrit1",
            "/bin/app --access_token sekrit2",
            "/bin/app --header X-Api-Key:sekrit3",
            "/bin/app Password: sekrit4",
            "/bin/app --password:sekrit5",
            r#"/bin/app {"password": "sekrit6"}"#,
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
        }
    }
    #[test]
    fn proof16_proc_evidence_never_pid0_masked_or_empty_binary() {
        let unit = parse_unit_file(
            "a.service",
            "/x/a.service",
            "[Service]\nExecStart=/usr/bin/daemon\n",
        );
        let mut svcs = vec![unit.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[unit.clone()], &[(0, vec!["daemon".into()])]),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Masked service/unit is never marked Running by a name match.
        let mut masked_unit = unit.clone();
        masked_unit.masked = true;
        let mut svcs = vec![masked_unit.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[masked_unit], &[(42, vec!["daemon".into()])]),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Empty basename on both sides is not a match.
        let slash = parse_unit_file("b.service", "/x/b.service", "[Service]\nExecStart=/\n");
        let mut svcs = vec![slash.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[slash], &[(42, vec!["/".into()])]),
            0
        );
        // Oversized argv0 is not truncated into evidence; oversized
        // unit text is refused whole, not parsed as a prefix.
        let big_arg = vec![b'x'; 8192];
        assert_eq!(parse_proc_cmdline(&big_arg), vec![String::new()]);
        let big_unit = format!(
            "[Service]\nExecStart=/usr/bin/daemon\n#{}",
            "x".repeat(300_000)
        );
        assert_eq!(
            parse_unit_file("a.service", "/x/a.service", &big_unit).exec_start,
            ""
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_install_without_target_is_static() {
        let empty = parse_unit_file(
            "a.service",
            "/x",
            "[Service]\nExecStart=/bin/a\n[Install]\n",
        );
        assert_eq!(empty.startup(), Startup::Static);
        let reset = parse_unit_file(
            "a.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nWantedBy=\n",
        );
        assert_eq!(reset.startup(), Startup::Static);
        let wanted = parse_unit_file("a.service", "/x", "[Install]\nWantedBy=multi-user.target\n");
        assert_eq!(wanted.startup(), Startup::Disabled);
        let also = parse_unit_file("a.service", "/x", "[Install]\nAlso=other.service\n");
        assert_eq!(also.startup(), Startup::Disabled);
        let alias = parse_unit_file("a.service", "/x", "[Install]\nAlias=alias.service\n");
        assert_eq!(alias.startup(), Startup::Disabled);
    }

    #[test]
    fn proof49_socket_reset_bool_and_trigger_reset() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Socket]\nListenStream=/run/a.sock\nListenDatagram=127.0.0.1:5353\nListenStream=\nAccept=yes\nAccept=banana\nService=other.service\nService=\n",
        );
        assert_eq!(sock.socket_listen, vec!["datagram:127.0.0.1:5353"]);
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service");
        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nPersistent=yes\nPersistent=banana\nUnit=other.service\nUnit=\n",
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup.service");
    }

    #[test]
    fn proof49_proc_evidence_path_and_cmdline_truncation() {
        let unit = parse_unit_file("a.service", "/x", "[Service]\nExecStart=/usr/sbin/daemon\n");
        let run = |units: &[UnitFile], procs: &[(u32, Vec<String>)]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            // Duplicate service rows would confuse the count; keep one.
            svcs.truncate(1);
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Same basename, different absolute path: not evidence.
        assert_eq!(run(&[unit.clone()], &[(42, vec!["/tmp/daemon".into()])]), 0);
        assert_eq!(run(&[unit.clone()], &[(42, vec!["daemon".into()])]), 1);
        assert_eq!(
            run(&[unit.clone()], &[(42, vec!["/usr/sbin/daemon".into()])]),
            1
        );
        // Duplicate identical evidence is still one process/unit.
        assert_eq!(
            run(
                &[unit.clone(), unit.clone()],
                &[(42, vec!["daemon".into()]), (42, vec!["daemon".into()])],
            ),
            1
        );
        // Relative ExecStart is not a systemd-runnable binary path.
        let rel = parse_unit_file("b.service", "/x", "[Service]\nExecStart=daemon\n");
        assert_eq!(run(&[rel], &[(42, vec!["/tmp/daemon".into()])]), 0);
        // Empty argv0 is evidence of no argv0, not a shift to argv1.
        assert_eq!(parse_proc_cmdline(b"\0/bin/evil\0"), vec!["", "/bin/evil"]);
        // A >512-byte arg is blanked, never truncated into a match.
        let long = format!("/{}daemon", "x/".repeat(300));
        assert_eq!(parse_proc_cmdline(long.as_bytes()), vec![String::new()]);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_redact_more_credential_forms() {
        for exec in [
            "/bin/app https://host/x?token=sekrit1&y=2",
            "/bin/app ;password=sekrit2",
            "/bin/app --passphrase sekrit3",
            "/bin/app --pwd=sekrit4",
            "/bin/app https://sekrit5@host/x",
            "/bin/app --password \"sekrit6 tail\"",
            "/bin/app --password=\"sekrit7 tail\"",
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
            assert!(!red.contains("tail"), "{exec} -> {red}");
        }
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_proc_pid_name_canonical() {
        assert_eq!(proc_pid_from_name("123"), Some(123));
        for bad in [
            "+123",
            "0123",
            "0",
            "",
            " 123",
            "123 ",
            "self",
            "9999999999",
        ] {
            assert_eq!(proc_pid_from_name(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_exec_start_prefix_grammar_and_systemd_booleans() {
        // systemd refuses duplicated/mutually-exclusive ExecStart
        // prefixes; stripping them all minted a runnable binary
        // (and proc-evidence Running) for a refused unit.
        for bad in ["--", "@@", "!!!", "::", "++", "!+", "+!"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={bad}/bin/true argv0\n"),
            );
            assert_eq!(u.exec_start, "", "{bad:?} prefix accepted");
        }
        // Valid combinations keep working (verified against
        // systemd-analyze): each category once, !! as one, @ argv0.
        for good in ["-", "+", "!", "!!", ":", "@", "-+", ":+", "-!!", "-@"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={good}/bin/true argv0\n"),
            );
            assert!(u.exec_start.starts_with("/bin/true"), "{good:?}: {u:?}");
        }
        // A later invalid ExecStart poisons, an empty reset clears.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/true\nExecStart=--/bin/evil\n",
        );
        assert_eq!(u.exec_start, "");
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=--/bin/evil\nExecStart=\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        // Full systemd boolean set: on/off/y/n/t/f are real values,
        // not invalid text that keeps the previous verdict.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=off\nAccept=on\n");
        assert_eq!(sock.socket_accept, Some(true));
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=n\n");
        assert!(!timer.timer_persistent);
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_format_spoof_identity_not_sanitized_into_truth() {
        // Sanitizing a format char out of Type= minted `oneshot`
        // and let a second ExecStart stand; User/Restart likewise
        // became clean identities. Refuse, do not repair.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\u{200b}\nUser=ro\u{200b}ot\nRestart=on-\u{200b}failure\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert_eq!(u.service_type, "");
        assert_eq!(u.user, "");
        assert_eq!(u.restart, "");
        assert_eq!(u.exec_start, "", "multiple ExecStart without real oneshot");
        // Format-spoofed ExecStart binary must not sanitize into a
        // runnable path (proc-match evidence).
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=/bin/tr\u{200b}ue\n",
        );
        assert_eq!(u.exec_start, "");
        // Socket/timer/path config values: refused whole, not repaired.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            "[Socket]\nListenStream=/run/x\u{200b}.sock\n",
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=Mon\u{200b} *-*-*\nOnBootSec=5\u{200b}min\n",
        );
        assert!(u.timer_on_calendar.is_empty());
        assert!(u.timer_monotonic.is_empty());
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/tmp/\u{200b}x\n");
        assert!(u.path_triggers.is_empty());
        // Clean pins still parse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nUser=root\nRestart=on-failure\nExecStart=/bin/true\n",
        );
        assert_eq!(u.service_type, "oneshot");
        assert_eq!(u.user, "root");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn proof147_list_unicode_separator_and_redact_key_folding() {
        // NBSP is not a systemd list separator: the joined token is
        // invalid and mints no dependencies. ASCII tab/space are.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\u{a0}cache.service\n",
        );
        assert!(u.after.is_empty(), "{:?}", u.after);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\tcache.service\n",
        );
        assert_eq!(u.after, vec!["db.service", "cache.service"]);
        // Credential keys spelled fullwidth / with combining or
        // format chars between letters still redact the value.
        for exec in [
            "/bin/x --\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2",
            "/bin/x --tok\u{200b}en=hunter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e} hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert_eq!(redact_exec("/bin/x --verbose"), "/bin/x --verbose");
    }
}
