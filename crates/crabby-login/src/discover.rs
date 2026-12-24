//! Real, read-only discovery for the greeter:
//!
//! - Login users from `/etc/passwd`, filtered the way display
//!   managers filter them (uid in the human range, a real login
//!   shell, not a system account). `/etc/shadow` is never read —
//!   this crate has no business near credential material.
//! - Desktop sessions from the XDG session directories
//!   (`/usr/share/wayland-sessions`, `/usr/share/xsessions`, plus
//!   `/usr/local/share/...` variants): each `*.desktop` file's
//!   `[Desktop Entry]` `Name`/`Exec`/`NoDisplay`/`Hidden`.
//!   `Exec` is kept as text here; only greetd mode parses it
//!   to argv for greetd `start_session` (never a shell).
//!
//! Both parsers are pure functions over text / directory listings
//! so they are unit-tested without touching the host. When
//! discovery finds nothing, callers fall back to the labelled
//! sample data in `model` and say so in the window.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{DesktopSession, LoginUser, SessionKind};
use crate::shell::sanitize_display_text;

/// Bounds for hostile or corrupt readout files: a greeter must
/// never allocate unbounded memory or render unbounded lists
/// because a file on disk says so.
pub const MAX_PASSWD_BYTES: u64 = 1024 * 1024;
pub const MAX_PASSWD_USERS: usize = 512;
pub const MAX_DESKTOP_BYTES: u64 = 64 * 1024;
pub const MAX_SESSIONS: usize = 128;
/// Per-directory listing bounds: a planted huge session
/// directory must not exhaust memory or stall the greeter by
/// sheer entry count before the session cap applies.
const MAX_SESSION_ENTRIES_SCANNED: usize = 4096;
const MAX_LINE_CHARS: usize = 4096;

fn read_bounded(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    // O_NONBLOCK + fstat: a fifo planted at a session/passwd
    // path must refuse, never block greeter discovery on open.
    // Symlinks to a regular file are still followed.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004;
        options.custom_flags(flags);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    // Read cap+1 bytes so oversize is proven, not truncated
    // into a parseable prefix: a truncated passwd/session
    // readout would silently present a partial user/session
    // list as the whole truth.
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {max_bytes} bytes", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "file is not valid UTF-8")
    })
}

/// Portable login-name shape: 1..=32 chars, starts alphanumeric
/// or `_`, then alphanumerics / `.` / `_` / `-`. Anything else
/// (spaces, controls, leading `-`, path separators) is not a
/// username a greeter should offer.
fn is_valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        // No trailing punctuation: "traildot." is not a login name.
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric() || c == '_')
            .unwrap_or(false)
}

/// Session ids come from file stems; keep them to the same
/// safe shape so an id can never be a path fragment.
fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        && id
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
}

/// Human uid range, matching the usual `UID_MIN`/`UID_MAX`
/// defaults in `/etc/login.defs` (1000..60000). `nobody` (65534)
/// and system accounts fall outside it.
pub const UID_MIN: u32 = 1000;
pub const UID_MAX: u32 = 60000;

fn is_login_shell(shell: &str) -> bool {
    // Absolute path, no whitespace/controls/arguments, no `.` or
    // `..` components, and the basename is a plausible shell
    // name — `/bin/bash -c evil` and `/bin/false/evil` are not
    // login shells.
    if !shell.starts_with('/') || shell.len() > 256 {
        return false;
    }
    // env/loader/privilege wrappers are not login shells
    // (proof13), same denylist as session Exec programs.
    if crate::live::is_wrapper_program(shell) {
        return false;
    }
    if shell.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut components = shell.split('/').skip(1).peekable();
    if components.peek().is_none() {
        return false;
    }
    let mut base = "";
    for component in components {
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        // A deny-name anywhere in the path (`/bin/false/evil`)
        // is not a login shell either.
        if matches!(
            component,
            "nologin"
                | "false"
                | "true"
                | "sync"
                | "halt"
                | "shutdown"
                | "git-shell"
                | "scponly"
                | "rssh"
        ) {
            return false;
        }
        // Every component is program-path shaped: shell
        // metacharacters/invisibles in a directory component
        // (`/bin/evil;rm/bash`) are not a login shell path.
        if !component
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return false;
        }
        base = component;
    }
    // The basename must look like a program name: "..." and
    // "-" pass a character-class check but are not shells.
    base.chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && base
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Parse `/etc/passwd` content into greeter-visible users.
/// Fields: name:passwd:uid:gid:gecos:home:shell. The display name
/// is the first GECOS subfield, falling back to the username.
/// Home directories are deliberately not retained or shown.
pub fn parse_passwd(content: &str) -> Vec<LoginUser> {
    // Bound the input even for direct callers: scanning a
    // hostile multi-megabyte string line by line is exactly
    // the work the bounded reader exists to refuse.
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return Vec::new();
    }
    let mut users: Vec<LoginUser> = Vec::new();
    // Identity signature excluding GECOS display text, parallel
    // to `users`, plus poisoned names/uids: a differing duplicate
    // name/uid is ambiguous identity evidence and removes both
    // rows instead of first-wins presenting one as ready.
    type Sig = (String, String, u32, String, String, String);
    let mut sig_by_name: std::collections::HashMap<String, Sig> = std::collections::HashMap::new();
    let mut sig_by_uid: std::collections::HashMap<u32, Sig> = std::collections::HashMap::new();
    let mut poisoned_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut poisoned_uids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // Every name/uid ever seen, including filtered rows
    // (proof7 shadowing; see below).
    let mut seen_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_uids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // split, not lines(): lines() strips a trailing \r, which
    // would launder a CRLF row into passwd shape. No early cap
    // break: the cap is applied after sorting so filler rows
    // cannot push a legitimate user out; input bytes bound
    // the work.
    for line in content.split('\n') {
        // No trimming: passwd fields are exact, and a
        // whitespace-padded name/uid/gid/shell is a different
        // (unresolvable) identity, not this user. The cap is
        // applied after sorting so filler rows cannot push a
        // legitimate user out; input bytes bound the work.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Claims are taken from the head fields below, before
        // the overlong/field-count/`\r` rejection (proof16
        // claim, main `\r` rejection, mirroring crabby-lock):
        // padding or CRLF-terminating the row must not bypass
        // the first-row claim; the row itself is never listed.
        let overlong = line.chars().count() > MAX_LINE_CHARS;
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 3 {
            continue;
        }
        // A three-field row (missing gid) still claims its
        // name/uid (proof23, mirroring lock parse_passwd_users):
        // NSS resolves this row, so a later twin must not
        // become the listed identity. It is filtered below by
        // the seven-field check.
        // Canonical fields only: trimming/sign/leading-zero
        // forms would let a second spelling of an identity
        // (or a duplicate uid) into the greeter list.
        let username = f[0];
        // First row wins name resolution (getpwnam) even when
        // that row is filtered out here (nologin shell, uid out
        // of range): claiming the name only for accepted rows
        // let a later row present a different shell/uid under
        // an identity authentication resolves to the first row.
        // Claim name and (canonical) uid independently, as in
        // crabby-lock: a duplicate-name row still claims its
        // uid and vice versa, and a locked/nologin first row
        // claims its uid too (proof15), so both claims run
        // before any filtering. Union with main's duplicate
        // poisoning: if the prior row was accepted (in
        // sig_by_name/sig_by_uid), fall through so a differing
        // duplicate poisons both instead of first-wins.
        // Canonical uid/gid decimal spellings, mirroring
        // lock: sign/leading-zero/whitespace forms are not
        // the identity other passwd readers resolve. A
        // non-canonical uid claims no uid; a canonical uid
        // with a bad gid still claims it (proof22).
        let canonical_id = |v: &str| -> Option<u32> {
            if v.is_empty()
                || v.len() > 10
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse::<u32>().ok().filter(|n| *n != u32::MAX)
        };
        // The uid claim depends only on the uid spelling
        // (proof22): NSS resolves this row for the uid
        // whatever the gid spelling, so a bad gid filters
        // the row out below but must not let a later twin
        // steal the uid.
        let canonical = canonical_id(f[2]);
        let gid_canonical = f.get(3).is_some_and(|g| canonical_id(g).is_some());
        let name_shadowed = seen_names.contains(username) && !sig_by_name.contains_key(username);
        seen_names.insert(username.to_string());
        let uid_shadowed = match canonical {
            Some(uid) => seen_uids.contains(&uid) && !sig_by_uid.contains_key(&uid),
            None => false,
        };
        if let Some(uid) = canonical {
            seen_uids.insert(uid);
        }
        // Exactly seven fields: an extra colon means the shell
        // field is not where this parser thinks it is. The
        // row still claimed its name/uid above, as does an
        // overlong or `\r`-bearing row. A shadowed row (prior
        // claim with no accepted signature) is refused; a
        // duplicate of an accepted row falls through to the
        // poisoning check below instead.
        if overlong || line.contains('\r') || f.len() != 7 || name_shadowed || uid_shadowed {
            continue;
        }
        let Some(uid) = canonical else {
            continue;
        };
        if !gid_canonical {
            continue;
        }
        // Locked (`!`/`!$6$...`) and passwordless (empty) rows
        // are not sign-in targets a greeter may offer as ready
        // (proof14); control/format/space in the field is not
        // passwd shape.
        if f[1].is_empty()
            || f[1].starts_with('!')
            || f[1].starts_with('*')
            || f[1]
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
        {
            continue;
        }
        // Home must be a clean absolute path even though it is
        // not retained: a relative/empty home is not a login
        // account shape a greeter should offer. Clean
        // components only: `//`, trailing slash and `.`/`..`
        // detours are not a home directory shape.
        if !f[5].starts_with('/')
            || f[5].len() > 256
            || f[5]
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
            || f[5]
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            continue;
        }
        let shell = f[6];
        if !is_valid_username(username)
            || !(UID_MIN..UID_MAX).contains(&uid)
            || !is_login_shell(shell)
        {
            continue;
        }
        if poisoned_names.contains(username) || poisoned_uids.contains(&uid) {
            continue;
        }
        let signature = (
            username.to_string(),
            f[1].to_string(),
            uid,
            f[3].to_string(),
            f[5].to_string(),
            shell.to_string(),
        );
        let prior = sig_by_name.get(username).or_else(|| sig_by_uid.get(&uid));
        if let Some(prior) = prior {
            if *prior == signature {
                continue; // identical/GECOS-only duplicate: keep first
            }
            poisoned_names.insert(prior.0.clone());
            poisoned_uids.insert(prior.2);
            poisoned_names.insert(username.to_string());
            poisoned_uids.insert(uid);
            continue;
        }
        sig_by_name.insert(username.to_string(), signature.clone());
        sig_by_uid.insert(uid, signature);
        // GECOS is display text other people can influence:
        // sanitise and cap it before it reaches the window.
        let gecos_name = sanitize_display_text(f[4].split(',').next().unwrap_or(""), 64);
        let display = if gecos_name.is_empty() {
            username.to_string()
        } else {
            gecos_name
        };
        users.push(LoginUser::new(
            username,
            display,
            uid,
            shell,
            format!("uid {uid} · {shell}"),
            false,
        ));
    }
    users.retain(|u| !poisoned_names.contains(&u.username) && !poisoned_uids.contains(&u.uid));
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then(a.username.cmp(&b.username)));
    users.truncate(MAX_PASSWD_USERS);
    users
}

/// Read the real `/etc/passwd` (Unix). Returns the users plus an
/// honest source label for the UI.
pub fn discover_users() -> (Vec<LoginUser>, String) {
    #[cfg(unix)]
    {
        match read_bounded(Path::new("/etc/passwd"), MAX_PASSWD_BYTES) {
            Ok(content) => {
                let users = parse_passwd(&content);
                let label = format!("/etc/passwd: {} login user(s) after filtering", users.len());
                return (users, label);
            }
            Err(e) => return (Vec::new(), format!("/etc/passwd unreadable: {e}")),
        }
    }
    #[allow(unreachable_code)]
    (Vec::new(), "no /etc/passwd on this platform".into())
}

/// `TryExec` names a program that must exist for the session
/// to be startable (Desktop Entry spec). Absolute paths are
/// checked directly; a bare name is looked up only in the
/// fixed system bin dirs (never `$PATH`/cwd, mirroring
/// `resolve_program`). Arguments, relative paths with
/// separators, and control/spoof characters are refused.
fn tryexec_present(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crabby_auth::is_format_spoof(c))
    {
        return false;
    }
    // Same trust discipline as the Exec program (proof20):
    // a wrapper name (env/loader/...) or a world-writable
    // file does not prove the session startable.
    if crate::live::is_wrapper_program(value) {
        return false;
    }
    let executable = |path: &Path| {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        // A symlink to a wrapper is still a wrapper.
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if canonical
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(crate::live::is_wrapper_program)
            {
                return false;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            // Setuid/setgid never proves startable (proof24).
            mode & 0o111 != 0 && mode & 0o002 == 0 && mode & 0o6000 == 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    };
    if value.starts_with('/') {
        executable(Path::new(value))
    } else if value.contains('/') {
        false
    } else {
        ["/usr/local/bin", "/usr/bin", "/bin"]
            .iter()
            .any(|dir| executable(&Path::new(dir).join(value)))
    }
}

/// Parse one session `.desktop` file. Returns `None` for
/// `NoDisplay=true` / `Hidden=true`, a missing `Name`, or a
/// a missing/duplicated `Type` or a `Type` other than
/// `Application`, any `OnlyShowIn`/`NotShowIn` restriction,
/// or a `TryExec` program that is not present.
/// Only the `[Desktop Entry]` group is
/// read; localized `Name[xx]` keys are ignored for now.
pub fn parse_desktop_session(
    id: &str,
    content: &str,
    kind: SessionKind,
    source: &str,
) -> Option<DesktopSession> {
    if !is_valid_session_id(id)
        || content.len() as u64 > MAX_DESKTOP_BYTES
        || source.len() > 1024
        || source
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
    {
        return None;
    }
    // CRLF is not the shape session writers emit; lines()
    // stripping CR would launder Exec/NoDisplay values.
    if content.contains('\r') {
        return None;
    }
    let mut in_entry = false;
    let mut seen_entry_group = false;
    let (mut name, mut exec) = (None::<String>, String::new());
    let mut seen_exec = false;
    let mut seen_type = false;
    // Raw first values of recognized keys: an identical duplicate
    // is one declaration, a differing duplicate is a splice.
    // (Type is stricter: exactly one, enforced below.)
    let mut seen_recognized: Vec<(&str, String)> = Vec::new();
    for raw in content.lines() {
        if raw.chars().count() > MAX_LINE_CHARS {
            // An overlong line inside [Desktop Entry] could
            // be a padded NoDisplay/Hidden/Type/Exec line:
            // skipping it would list a hidden session or
            // accept a later duplicate Exec. Fail closed.
            if in_entry {
                return None;
            }
            continue;
        }
        // ASCII space/tab padding only: Unicode whitespace is not
        // padding session writers emit and must not trim-launder
        // a group/key/value into a trusted identity.
        let line = raw.trim_matches(|c| c == ' ' || c == '\t');
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second [Desktop Entry] group must not splice
                // one identity's Name with another group's Exec
                // (proof14; launcher parity, proof118).
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if !in_entry || line.is_empty() || line.starts_with('#') {
            continue;
        }
        // A non-empty, non-comment line without '=' is not a
        // Desktop Entry line (proof16): skipping it let a
        // malformed first `Hidden`/`Exec`/`Type` declaration
        // hide behind a later valid duplicate.
        let Some((key, value)) = line.split_once('=') else {
            // A malformed in-entry line (`NoDisplay true`) must
            // not be skipped into a shown session.
            return None;
        };
        let (key, value) = (
            key.trim_matches(|c| c == ' ' || c == '\t'),
            value.trim_matches(|c| c == ' ' || c == '\t'),
        );
        // A format-char-spoofed key (`NoDisplay<ZWSP>=true`)
        // is not an unknown key to ignore: it poisons the file
        // instead of showing a session meant to be hidden.
        if key
            .chars()
            .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
        {
            return None;
        }
        if matches!(key, "Name" | "Exec" | "Type" | "NoDisplay" | "Hidden") {
            if let Some((_, first)) = seen_recognized.iter().find(|(k, _)| *k == key) {
                // Type is exactly-one (proof11): even an
                // identical repeat is not a session entry.
                if first != value || key == "Type" {
                    return None;
                }
                continue;
            }
            seen_recognized.push((key, value.to_string()));
        }
        match key {
            "Name" if name.is_none() => name = Some(sanitize_display_text(value, 80)),
            "Exec" if !seen_exec => {
                // First value wins even when empty: a later
                // duplicate must not supply a command the file
                // first omitted. Model text only, never
                // executed; still reject control characters,
                // and refuse an oversize Exec whole instead of
                // truncating it into a different command.
                seen_exec = true;
                if value.chars().count() > 512
                    || value
                        .chars()
                        .any(|c| c.is_control() || crabby_auth::is_format_spoof(c))
                    // Validate the command at discovery
                    // (proof16): a wrapper/field-code-only/
                    // manufactured-option Exec can never
                    // start, so listing it is false-ready.
                    || crate::live::parse_exec_argv(value).is_err()
                {
                    return None;
                }
                exec = value.to_string();
            }
            "Type" => {
                // Exactly one Type=Application: missing or
                // duplicated Type is not a session entry.
                if seen_type || value != "Application" {
                    return None;
                }
                seen_type = true;
            }
            // ShowIn restrictions are honoured by refusing:
            // listing a session restricted to another
            // desktop is a false-ready sign-in target.
            "OnlyShowIn" | "NotShowIn" => return None,
            // TryExec is honoured (proof13): every occurrence
            // must name a present executable, or the session
            // is not startable and must not be listed.
            "TryExec" if !tryexec_present(value) => return None,
            // Fail safe: anything but the exact boolean `false`
            // hides the session (`true`, `FALSE`, `1`, garbage
            // alike; launcher parity).
            "NoDisplay" | "Hidden" if value != "false" => return None,
            _ => {}
        }
    }
    let name = name.filter(|n| !n.is_empty())?;
    if !seen_type || !seen_exec || exec.is_empty() {
        // A session with no Exec is not startable; listing it
        // would present a false-ready sign-in target.
        return None;
    }
    Some(DesktopSession {
        id: id.to_string(),
        name,
        kind,
        exec,
        source: source.to_string(),
    })
}

/// Whether a session file explicitly hides or restricts
/// itself (`Hidden`/`NoDisplay` non-false, or any
/// `OnlyShowIn`/`NotShowIn`, in `[Desktop Entry]`).
/// A trusted such file in a higher-priority directory
/// masks the same id in lower directories (XDG desktop-id
/// shadowing); without this, deleting/hiding/restricting a
/// session in /usr/local resurrects the /usr/share copy
/// (proof15 for the ShowIn restrictions).
fn desktop_session_is_hidden(content: &str) -> bool {
    if content.len() as u64 > MAX_DESKTOP_BYTES {
        return false;
    }
    let mut in_entry = false;
    for raw in content.lines() {
        // No overlong-line skip here (unlike the session
        // parser, which fails closed on them): padding a
        // `Hidden=true` line past the line cap must not make
        // the hide invisible to masking while the parser
        // rejects the file, or the lower-priority duplicate
        // resurrects. The whole file is already capped at
        // MAX_DESKTOP_BYTES, so trimming every line is
        // bounded; a padded section header trims the same way.
        // An overlong line merely mentioning a hide key
        // in-entry also masks (proof171), rather than
        // resurrecting a lower-priority copy.
        if raw.chars().count() > MAX_LINE_CHARS
            && in_entry
            && (raw.contains("NoDisplay") || raw.contains("Hidden"))
        {
            return true;
        }
        // Fail-closed masking recognises the group even under
        // Unicode padding the strict parser refuses.
        let line = raw.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // A malformed bare hide/restrict declaration
            // still masks (proof16: bare `OnlyShowIn`/
            // `NotShowIn` too; main: `NoDisplay true` form),
            // rather than resurrecting the lower-priority
            // copy.
            let word = line.split_whitespace().next().unwrap_or("");
            if matches!(word, "NoDisplay" | "Hidden" | "OnlyShowIn" | "NotShowIn") {
                return true;
            }
            continue;
        };
        // Format/whitespace-spoofed hide keys mask too, and only
        // the exact ASCII-padded `false` is an explicit unhide.
        // OnlyShowIn/NotShowIn restrictions mask as well
        // (proof15): a restricted higher-priority session must
        // not resurrect the lower-priority copy.
        let cleaned: String = key
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace() && !crabby_auth::is_format_spoof(*c))
            .collect();
        let value = value
            .trim_end_matches('\r')
            .trim_matches(|c| c == ' ' || c == '\t');
        if (matches!(cleaned.as_str(), "NoDisplay" | "Hidden") && value != "false")
            || matches!(cleaned.as_str(), "OnlyShowIn" | "NotShowIn")
        {
            return true;
        }
    }
    false
}

/// Trust check for a session file. World-writable is never
/// trusted (anyone can choose the command run after someone
/// else logs in). In system session dirs the file must also
/// be root-owned and not group-writable: a user-owned or
/// group-writable file planted there is the same attack
/// with cleaner permissions. Outside system dirs (tests,
/// per-user dirs) group-writable by the owner's own group
/// (umask 002) is ordinary and allowed.
fn session_file_trusted(dir: &Path, mode: u32, uid: u32) -> bool {
    if mode & 0o002 != 0 {
        return false;
    }
    if dir.starts_with("/usr") || dir.starts_with("/etc") {
        return uid == 0 && mode & 0o020 == 0;
    }
    true
}

/// Standard XDG session directories, Wayland first.
pub fn session_dirs() -> Vec<(PathBuf, SessionKind)> {
    let mut dirs = Vec::new();
    for base in ["/usr/local/share", "/usr/share"] {
        dirs.push((
            PathBuf::from(base).join("wayland-sessions"),
            SessionKind::Wayland,
        ));
        dirs.push((PathBuf::from(base).join("xsessions"), SessionKind::X11));
    }
    dirs
}

/// Discover sessions from the given directories (injectable for
/// tests). Duplicate ids keep the first occurrence (so
/// `/usr/local/share` wins over `/usr/share`). Sorted by name.
pub fn discover_sessions_in(dirs: &[(PathBuf, SessionKind)]) -> Vec<DesktopSession> {
    discover_sessions_capped(
        dirs,
        MAX_SESSION_ENTRIES_SCANNED,
        // Parse attempts cover the whole scanned entry
        // budget: a smaller attempt cap let sorted junk
        // .desktop files crowd out the real session
        // (proof19, extending proof18).
        MAX_SESSION_ENTRIES_SCANNED,
    )
}

fn discover_sessions_capped(
    dirs: &[(PathBuf, SessionKind)],
    max_scanned: usize,
    max_paths: usize,
) -> Vec<DesktopSession> {
    let mut sessions: Vec<DesktopSession> = Vec::new();
    let mut seen_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (dir, kind) in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        // Scan the bounded entry stream collecting only
        // .desktop candidates, sort, then parse in sorted
        // order until enough *valid* sessions (proof18):
        // capping paths in readdir order let junk files
        // crowd out every real session. Parse attempts are
        // separately bounded so work stays finite.
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries.take(max_scanned) {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.extension().map(|e| e == "desktop").unwrap_or(false) {
                paths.push(path);
            }
        }
        paths.sort();
        let mut attempts = 0usize;
        for path in paths {
            if sessions.len() >= MAX_SESSIONS || attempts >= max_paths {
                break;
            }
            attempts += 1;
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if seen_ids.contains(id) {
                continue;
            }
            // Regular files only, no symlinks, bounded size: a
            // planted link or huge file in a session directory
            // must not redirect or exhaust the greeter.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !session_file_trusted(dir, meta.mode(), meta.uid()) {
                    continue;
                }
            }
            // A trusted regular file claims its id even when
            // oversize/unreadable: padding a Hidden=true file
            // past the cap must not resurrect the
            // lower-priority duplicate it masks.
            if meta.len() > MAX_DESKTOP_BYTES {
                seen_ids.insert(id.to_string());
                continue;
            }
            let Ok(content) = read_bounded(&path, MAX_DESKTOP_BYTES) else {
                seen_ids.insert(id.to_string());
                continue;
            };
            if let Some(session) =
                parse_desktop_session(id, &content, *kind, &path.display().to_string())
            {
                seen_ids.insert(id.to_string());
                sessions.push(session);
            } else if desktop_session_is_hidden(&content) {
                // Trusted (checked above) explicit hide or
                // ShowIn restriction: claim the id so a
                // lower-priority duplicate cannot resurrect
                // it. Merely invalid files do not mask.
                seen_ids.insert(id.to_string());
            }
        }
    }
    sessions.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    sessions
}

/// Real discovery over the standard dirs, with a source label.
pub fn discover_sessions() -> (Vec<DesktopSession>, String) {
    let dirs = session_dirs();
    let sessions = discover_sessions_in(&dirs);
    let existing: Vec<String> = dirs
        .iter()
        .filter(|(d, _)| Path::new(d).is_dir())
        .map(|(d, _)| d.display().to_string())
        .collect();
    let label = if existing.is_empty() {
        "no wayland-sessions/xsessions directories found".to_string()
    } else {
        format!("{}: {} session(s)", existing.join(", "), sessions.len())
    };
    (sessions, label)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_oversize_hidden_session_still_masks_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-mask8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        let mut hidden =
            String::from("[Desktop Entry]\nType=Application\nName=Foo\nExec=foo\nHidden=true\n#");
        hidden.push_str(&"x".repeat((MAX_DESKTOP_BYTES as usize) + 10));
        std::fs::write(high.join("foo.desktop"), hidden).unwrap();
        std::fs::write(
            low.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=foo\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(high, SessionKind::Wayland), (low, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "{sessions:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,,,:/home/roshan:/bin/bash
family:x:1001:1001:Family:/home/family:/usr/bin/fish
svc:x:1002:1002:Service:/srv/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
noname:x:1003:1003::/home/noname:/bin/zsh
broken line without fields
roshan:x:1000:1000:Duplicate:/home/roshan:/bin/bash
";

    #[test]
    fn passwd_filtering_keeps_only_login_users() {
        let users = parse_passwd(PASSWD);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["roshan", "family", "noname"]);
        assert_eq!(users[0].display_name, "Roshan Kumar Singh");
        assert_eq!(users[0].initials(), "RK");
        assert_eq!(users[2].display_name, "noname", "empty GECOS falls back");
        assert!(users.iter().all(|u| !u.sample));
        // Home paths are not retained anywhere in the model.
        assert!(!format!("{users:?}").contains("/home/"));
    }

    #[test]
    fn desktop_session_parsing_and_hiding() {
        let ok = "[Desktop Entry]\nType=Application\nName=Crabby Shell\nComment=Wayland session\nExec=crabby-shell\nDesktopNames=Crabby\n";
        let s = parse_desktop_session(
            "crabby-shell",
            ok,
            SessionKind::Wayland,
            "/x/crabby-shell.desktop",
        )
        .unwrap();
        assert_eq!(s.name, "Crabby Shell");
        assert_eq!(s.exec, "crabby-shell");
        assert_eq!(s.kind, SessionKind::Wayland);

        let hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=x\nNoDisplay=true\n";
        assert!(parse_desktop_session("h", hidden, SessionKind::X11, "/x").is_none());
        let no_name = "[Desktop Entry]\nExec=x\n";
        assert!(parse_desktop_session("n", no_name, SessionKind::X11, "/x").is_none());
        let wrong_type = "[Desktop Entry]\nName=Link\nType=Link\nExec=x\n";
        assert!(parse_desktop_session("l", wrong_type, SessionKind::X11, "/x").is_none());
        // Keys outside [Desktop Entry] are ignored.
        let other_group = "[Desktop Action foo]\nName=Nope\n[Desktop Entry]\nType=Application\nName=Real\nExec=r\n";
        assert_eq!(
            parse_desktop_session("r", other_group, SessionKind::X11, "/x")
                .unwrap()
                .name,
            "Real"
        );
    }

    #[test]
    fn session_discovery_dedupes_and_sorts() {
        let base = std::env::temp_dir().join(format!("crabby-login-test-{}", std::process::id()));
        let way = base.join("wayland-sessions");
        let x = base.join("xsessions");
        std::fs::create_dir_all(&way).unwrap();
        std::fs::create_dir_all(&x).unwrap();
        std::fs::write(
            way.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby Shell\nExec=crabby-shell\n",
        )
        .unwrap();
        std::fs::write(
            x.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby X11 dup\nExec=c\n",
        )
        .unwrap();
        std::fs::write(
            x.join("openbox.desktop"),
            "[Desktop Entry]\nType=Application\nName=Openbox\nExec=openbox-session\n",
        )
        .unwrap();
        std::fs::write(x.join("notes.txt"), "Name=Not a session").unwrap();
        let sessions = discover_sessions_in(&[(way, SessionKind::Wayland), (x, SessionKind::X11)]);
        let names: Vec<&str> = sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["Crabby Shell", "Openbox"],
            "first dir wins on duplicate id"
        );
        assert_eq!(sessions[1].kind, SessionKind::X11);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn passwd_rejects_hostile_rows() {
        let content = "\
good:x:1000:1000:Good User:/home/good:/bin/bash
bad name:x:1001:1001:Bad:/home/bad:/bin/bash
-evil:x:1002:1002:Evil:/home/evil:/bin/bash
args:x:1003:1003:Args:/home/args:/bin/bash -c id
trick:x:1004:1004:Trick:/home/trick:/bin/false/evil
extra:x:1005:1005:Extra:field:/home/extra:/bin/bash
spoof:x:1006:1006:Evil\u{202e}Name:/home/spoof:/bin/zsh
dotshell:x:1007:1007:Dot:/home/dot:/bin/...
dashshell:x:1008:1008:Dash:/home/dash:/bin/-
traildot.:x:1009:1009:Trail:/home/trail:/bin/bash
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["good", "spoof"]);
        assert_eq!(users[1].display_name, "EvilName", "bidi override stripped");
    }

    #[test]
    fn desktop_session_first_wins_and_fail_safe_hiding() {
        // Duplicate singletons refuse (proof14).
        // Differing duplicate recognized keys are a splice
        // (proof171), not first-wins identity.
        let dup =
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=real\nExec=evil\n";
        assert!(parse_desktop_session("real", dup, SessionKind::Wayland, "/x").is_none());
        for hidden in ["true", "True", "1", "yes", "garbage"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nHidden={hidden}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "Hidden={hidden} must hide"
            );
        }
        let shown = "[Desktop Entry]\nType=Application\nName=X\nHidden=false\nNoDisplay=false\nExec=x-session\n";
        assert!(parse_desktop_session("x", shown, SessionKind::X11, "/x").is_some());
        // Hostile ids and control-laden exec are refused.
        assert!(parse_desktop_session("../x", shown, SessionKind::X11, "/x").is_none());
        assert!(parse_desktop_session(".hidden", shown, SessionKind::X11, "/x").is_none());
        assert!(parse_desktop_session("-x", shown, SessionKind::X11, "/x").is_none());
        let ctrl = "[Desktop Entry]\nType=Application\nName=X\nExec=run\u{1b}[31m\n";
        assert!(parse_desktop_session("x", ctrl, SessionKind::X11, "/x").is_none());
        // Bidi-spoofed names are sanitised.
        let spoof = "[Desktop Entry]\nType=Application\nName=Evil\u{202e}Shell\nExec=x\n";
        assert_eq!(
            parse_desktop_session("x", spoof, SessionKind::X11, "/x")
                .unwrap()
                .name,
            "EvilShell"
        );
    }

    #[test]
    fn session_listing_is_bounded_during_iteration() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-listbounds-{}", std::process::id()));
        let dir = base.join("wayland-sessions");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..20 {
            std::fs::write(
                dir.join(format!("s{i:02}.desktop")),
                format!("[Desktop Entry]\nType=Application\nName=S{i:02}\nExec=s{i}\n"),
            )
            .unwrap();
        }
        // Path cap honoured even though 20 valid sessions exist.
        let capped = discover_sessions_capped(&[(dir.clone(), SessionKind::Wayland)], 4096, 3);
        assert_eq!(capped.len(), 3);
        // Scanned cap honoured: scanning 2 entries yields at
        // most 2 sessions however many files exist.
        let scanned = discover_sessions_capped(&[(dir.clone(), SessionKind::Wayland)], 2, 256);
        assert!(scanned.len() <= 2);
        // Public entry point still finds all 20.
        assert_eq!(
            discover_sessions_in(&[(dir, SessionKind::Wayland)]).len(),
            20
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_exec_duplicate_and_oversize_are_strict() {
        // An empty first Exec still wins: a later duplicate
        // must not supply the command the file first omitted.
        let dup = "[Desktop Entry]\nType=Application\nName=X\nExec=\nExec=evil\n";
        assert!(
            parse_desktop_session("x", dup, SessionKind::Wayland, "/x").is_none(),
            "empty first Exec is not a startable session"
        );
        // An oversize Exec is refused whole, never truncated
        // into a different command.
        let huge = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec={}\n",
            "x".repeat(600)
        );
        assert!(parse_desktop_session("x", &huge, SessionKind::Wayland, "/x").is_none());
        // Parsers bound their input even when called directly
        // with hostile text, not only via the bounded reader.
        let big_passwd = "good:x:1000:1000:Good:/home/good:/bin/bash\n".repeat(30_000);
        assert!(
            parse_passwd(&big_passwd).is_empty(),
            "oversize passwd refused"
        );
        let big_desktop = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\n{}",
            "#".repeat(70_000)
        );
        assert!(parse_desktop_session("x", &big_desktop, SessionKind::Wayland, "/x").is_none());
    }

    #[test]
    fn read_bounded_refuses_oversize_instead_of_truncating() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-readbounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("big.txt");
        std::fs::write(&path, "x".repeat(2048)).unwrap();
        assert!(read_bounded(&path, 1024).is_err(), "oversize is an error");
        assert_eq!(read_bounded(&path, 2048).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn session_discovery_skips_symlinks_and_huge_files() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-hostile-{}", std::process::id()));
        let dir = base.join("wayland-sessions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real\nExec=real\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.join("real.desktop"), dir.join("link.desktop")).unwrap();
        let huge = format!(
            "[Desktop Entry]\nType=Application\nName=Huge\nExec={}\n",
            "x".repeat(70_000)
        );
        std::fs::write(dir.join("huge.desktop"), huge).unwrap();
        let sessions = discover_sessions_in(&[(dir, SessionKind::Wayland)]);
        let names: Vec<&str> = sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Real"]);
        // A fifo readout path refuses, never blocks discovery.
        let fifo = base.join("passwd-fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(read_bounded(&fifo, MAX_PASSWD_BYTES).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proof5_session_without_exec_and_writable_session_file_refused() {
        assert!(
            parse_desktop_session(
                "x",
                "[Desktop Entry]\nType=Application\nName=X\n",
                SessionKind::Wayland,
                "/x"
            )
            .is_none(),
            "session with no Exec is not startable"
        );
        assert!(parse_desktop_session(
            "x",
            "[Desktop Entry]\nType=Application\nName=X\nExec=\n",
            SessionKind::Wayland,
            "/x"
        )
        .is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base =
                std::env::temp_dir().join(format!("crabby-login-proof5-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            let path = base.join("evil.desktop");
            std::fs::write(
                &path,
                "[Desktop Entry]\nType=Application\nName=Evil\nExec=/tmp/evil\n",
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            let sessions = discover_sessions_in(&[(base.clone(), SessionKind::Wayland)]);
            assert!(sessions.is_empty(), "world-writable session file refused");
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn proof5_passwd_rejects_duplicate_uid_and_noncanonical_fields() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash
mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash
 spaced :x:1001:1001:Spaced:/home/spaced:/bin/bash
plus:x:+1002:1002:Plus:/home/plus:/bin/bash
leadzero:x:01003:1003:Lead:/home/lead:/bin/bash
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert!(
            names.is_empty(),
            "differing duplicate uid poisons both (proof171): {names:?}"
        );
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_passwd_gid_home_and_no_trim() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
badgid:x:1001:banana:Bad:/home/bad:/bin/bash
leadgid:x:1002:01002:Lead:/home/lead:/bin/bash
relhome:x:1003:1003:Rel:relative/home:/bin/bash
emptyhome:x:1004:1004:Empty::/bin/bash
 leadspace:x:1005:1005:Lead:/home/lead:/bin/bash
trailspace:x:1006:1006:Trail:/home/trail:/bin/bash \n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["good"]);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn session_file_trust_scopes_group_writable_and_owner() {
        // System dirs: root-owned, not group/world-writable.
        assert!(session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o644,
            0
        ));
        assert!(!session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o664,
            0
        ));
        assert!(!session_file_trusted(
            Path::new("/usr/share/wayland-sessions"),
            0o644,
            1000
        ));
        assert!(!session_file_trusted(Path::new("/etc/xsessions"), 0o666, 0));
        // Per-user/test dirs: own-group writable (umask 002)
        // is ordinary; world-writable never is.
        assert!(session_file_trusted(
            Path::new("/tmp/sessions"),
            0o664,
            1000
        ));
        assert!(!session_file_trusted(
            Path::new("/tmp/sessions"),
            0o666,
            1000
        ));
    }
    #[test]
    #[cfg(unix)]
    fn world_writable_session_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-login-p3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("evil.desktop");
        std::fs::write(
            &path,
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=/tmp/evil\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let sessions = discover_sessions_in(&[(dir.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.is_empty(),
            "world-writable session must be refused"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sessions = discover_sessions_in(&[(dir, SessionKind::Wayland)]);
        assert_eq!(sessions.len(), 1);
    }
}

#[cfg(test)]
mod proof3_overlong_tests {
    use super::*;
    #[test]
    fn padded_hide_line_fails_closed() {
        let pad = " ".repeat(5000);
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\nNoDisplay=true{pad}\n"
        );
        assert!(parse_desktop_session("x", &text, SessionKind::Wayland, "test").is_none());
        let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec={pad}\nExec=evil\n");
        assert!(parse_desktop_session("x", &text, SessionKind::Wayland, "test").is_none());
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn passwd_canonical_identity_gid_and_shells() {
        let content = "\x20alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
bob:x:1001:garbage:Bob:/home/bob:/bin/bash\n\
carol:x:1002:1002:Carol:/home/carol:/usr/bin/git-shell\n\
dave:x:1003:1003:Dave:/home/dave:/bin/true\n\
erin:x:1004:01004:Erin:/home/erin:/bin/bash\n\
frank:x:1005:1005:Frank:/home/frank:/bin/bash \n\
gina:x:1006:1006:Gina:/home/gina:/bin/bash\n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["gina"]);
    }

    #[test]
    fn passwd_cap_applies_after_sorting() {
        // 512 high-uid filler rows must not crowd out a
        // later low-uid legitimate user.
        let mut content = String::new();
        for i in 0..512u32 {
            content.push_str(&format!(
                "filler{i}:x:{}:{}:F:/home/f:/bin/bash\n",
                2000 + i,
                2000 + i
            ));
        }
        content.push_str("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
        let users = parse_passwd(&content);
        assert_eq!(users.len(), MAX_PASSWD_USERS);
        assert_eq!(users[0].username, "alice");
    }

    #[test]
    fn hidden_higher_priority_session_masks_lower_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-proof4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        std::fs::write(
            hi.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=crabby\nHidden=true\n",
        )
        .unwrap();
        std::fs::write(
            lo.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=crabby\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(hi, SessionKind::Wayland), (lo, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "hidden entry masks the duplicate");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_padded_hidden_line_still_masks_lower_duplicate() {
        let base = std::env::temp_dir().join(format!("crabby-login-proof5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        let pad = " ".repeat(5000);
        std::fs::write(
            hi.join("crabby.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Crabby\nExec=crabby\nHidden=true{pad}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            lo.join("crabby.desktop"),
            "[Desktop Entry]\nType=Application\nName=Crabby\nExec=crabby\n",
        )
        .unwrap();
        let sessions =
            discover_sessions_in(&[(hi, SessionKind::Wayland), (lo, SessionKind::Wayland)]);
        assert!(sessions.is_empty(), "padded Hidden must mask: {sessions:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_filtered_first_passwd_row_shadows_later_identity() {
        // NSS resolves the FIRST alice (nologin); the greeter must
        // not offer the second row's shell/uid as that identity.
        let content = "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin\n\
                       alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                       bob:x:1001:1001:Bob:/home/bob:/bin/bash\n\
                       mallory:x:1001:1001:M:/home/m:/bin/bash\n\
                       carol:x:1002:1002:Carol:/home/carol:/usr/sbin/nologin\n\
                       dave:x:1002:1002:Dave:/home/dave:/bin/bash\n";
        let users = parse_passwd(content);
        assert!(users.iter().all(|u| u.username != "alice"), "{users:?}");
        // Union chief-call: bob/mallory are two differing valid
        // rows sharing uid 1001, so main's duplicate poisoning
        // (proof171) removes BOTH -- stricter than proof7's
        // first-valid-row-wins pin, which this updates.
        assert!(users.is_empty(), "{users:?}");
        assert!(
            users.iter().all(|u| u.username != "dave"),
            "uid shadowed by filtered row: {users:?}"
        );
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_desktop_session_requires_type_and_showin() {
        let ok = "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\n";
        assert!(parse_desktop_session("plasma", ok, SessionKind::Wayland, "test").is_some());
        let no_type = "[Desktop Entry]\nName=Plasma\nExec=startplasma\n";
        assert!(
            parse_desktop_session("plasma", no_type, SessionKind::Wayland, "test").is_none(),
            "missing Type listed as session"
        );
        let dup_type =
            "[Desktop Entry]\nType=Application\nType=Link\nName=Plasma\nExec=startplasma\n";
        assert!(parse_desktop_session("plasma", dup_type, SessionKind::Wayland, "test").is_none());
        let only =
            "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\nOnlyShowIn=GNOME;\n";
        assert!(
            parse_desktop_session("plasma", only, SessionKind::Wayland, "test").is_none(),
            "OnlyShowIn ignored"
        );
        let not =
            "[Desktop Entry]\nType=Application\nName=Plasma\nExec=startplasma\nNotShowIn=KDE;\n";
        assert!(
            parse_desktop_session("plasma", not, SessionKind::Wayland, "test").is_none(),
            "NotShowIn ignored"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_session_tryexec_missing_not_listed() {
        // TryExec naming a binary that does not exist: the session
        // is not startable and must not be listed as ready.
        let text = "[Desktop Entry]\nType=Application\nName=Ghost\nExec=ghost-session\nTryExec=/nonexistent/crabby-proof13-ghost\n";
        assert!(
            parse_desktop_session("ghost", text, SessionKind::Wayland, "/x").is_none(),
            "session with missing TryExec listed as ready"
        );
    }

    #[test]
    fn proof13_passwd_env_and_loader_shells_not_login_users() {
        // env / the dynamic loader as the login shell are wrapper
        // injection, not shells (cf. session Exec refusal).
        let content = "a:x:1000:1000:A:/home/a:/usr/bin/env\n\
            b:x:1001:1001:B:/home/b:/lib64/ld-linux-x86-64.so.2\n\
            c:x:1002:1002:C:/home/c:/usr/bin/sudo\n";
        assert!(
            parse_passwd(content).is_empty(),
            "{:?}",
            parse_passwd(content)
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_locked_passwd_and_duplicate_desktop_singletons_refused() {
        for field in ["!", "*", "", "!!"] {
            let text = format!("alice:{field}:1000:1000:Alice:/home/alice:/bin/bash\n");
            assert!(parse_passwd(&text).is_empty(), "field {field:?} listed");
        }
        for text in [
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=real\n",
            "[Desktop Entry]\nType=Application\nName=Real\nExec=real\nExec=evil\n",
            "[Desktop Entry]\nType=Application\nName=Real\n[Desktop Entry]\nExec=evil\n",
        ] {
            assert!(
                parse_desktop_session("real", text, SessionKind::Wayland, "/x").is_none(),
                "duplicate merged: {text:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_passwd_and_desktop_strict() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
locked:!:1001:1001:Locked:/home/locked:/bin/bash
lockedhash:!$6$abc:1002:1002:LH:/home/lh:/bin/bash
nopass::1003:1003:NP:/home/np:/bin/bash
dotdot:x:1004:1004:DD:/home/../etc:/bin/bash
dblslash:x:1005:1005:DS://home/ds:/bin/bash
trailhome:x:1006:1006:TH:/home/th/:/bin/bash
metashell:x:1007:1007:MS:/home/ms:/bin/evil;rm/bash
dotshell2:x:1008:1008:DS2:/home/ds2:/bin/bash.
crlf:x:1009:1009:CR:/home/cr:/bin/bash\r
";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(
            names,
            ["good"],
            "locked/passwordless/traversing/metachar rows refused"
        );
        // Session id trailing punctuation and Exec invisible/NBSP tricks.
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n";
        assert!(parse_desktop_session("x.", ok, SessionKind::Wayland, "/x").is_none());
        assert!(parse_desktop_session("x-", ok, SessionKind::Wayland, "/x").is_none());
        for exec in ["x\u{2800}--flag", "x\u{a0}--flag", "x\u{2061}"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec={exec}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::Wayland, "/x").is_none(),
                "Exec {exec:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_restricted_higher_priority_session_masks_lower_duplicate() {
        // A trusted higher-priority session restricted with
        // OnlyShowIn/NotShowIn masks the same id below it
        // (like Hidden, proof8): the lower valid copy must
        // not resurrect a session the higher dir restricted.
        let base =
            std::env::temp_dir().join(format!("crabby-login-proof15-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(&high).unwrap();
        std::fs::create_dir_all(&low).unwrap();
        std::fs::write(
            high.join("foo.desktop"),
            "[Desktop Entry]\nType=Application\nName=Foo\nExec=foo\nOnlyShowIn=GNOME;\n",
        )
        .unwrap();
        std::fs::write(
            high.join("bar.desktop"),
            "[Desktop Entry]\nType=Application\nName=Bar\nExec=bar\nNotShowIn=KDE;\n",
        )
        .unwrap();
        for id in ["foo", "bar"] {
            std::fs::write(
                low.join(format!("{id}.desktop")),
                format!("[Desktop Entry]\nType=Application\nName={id}\nExec={id}\n"),
            )
            .unwrap();
        }
        let sessions =
            discover_sessions_in(&[(high, SessionKind::Wayland), (low, SessionKind::Wayland)]);
        let ids: Vec<&str> = sessions.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.is_empty(), "restricted session resurrected: {ids:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    fn session(exec: &str) -> String {
        format!("[Desktop Entry]\nType=Application\nName=X\nExec={exec}\n")
    }

    #[test]
    fn proof16_session_exec_validated_at_discovery() {
        // A session that can never start (wrapper, field code
        // only, manufactured option, unterminated quote) must
        // not be listed as a sign-in target.
        for exec in [
            "env LD_PRELOAD=/tmp/x.so crabby-shell",
            "sudo crabby-shell",
            "%f",
            "--force",
            "\"unterminated",
        ] {
            assert!(
                parse_desktop_session("x", &session(exec), SessionKind::Wayland, "test").is_none(),
                "unstartable Exec listed: {exec:?}"
            );
        }
        assert!(
            parse_desktop_session("x", &session("crabby-shell"), SessionKind::Wayland, "test")
                .is_some(),
            "plain session lost"
        );
    }

    #[test]
    fn proof16_malformed_desktop_line_does_not_hide_singleton() {
        for content in [
            "[Desktop Entry]\nType=Application\nName=X\nHidden\nHidden=false\nExec=crabby-shell\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec\nExec=crabby-shell\n",
            "[Desktop Entry]\nType\nType=Application\nName=X\nExec=crabby-shell\n",
        ] {
            assert!(
                parse_desktop_session("x", content, SessionKind::Wayland, "test").is_none(),
                "malformed singleton line bypassed duplicate refusal: {content:?}"
            );
        }
    }

    #[test]
    fn proof16_overlong_first_passwd_row_still_claims_name_and_uid() {
        let pad = "x".repeat(5000);
        let by_uid = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash\n"
        );
        assert!(
            parse_passwd(&by_uid).is_empty(),
            "overlong locked first row let a later uid row list"
        );
        let by_name = format!(
            "alice:!:1000:1000:{pad}:/home/alice:/usr/sbin/nologin\n\
             alice:x:1001:1001:Alice:/home/alice:/bin/bash\n"
        );
        assert!(
            parse_passwd(&by_name).is_empty(),
            "overlong first row let a later same-name row list"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_junk_desktop_files_do_not_crowd_out_real_session() {
        let root =
            std::env::temp_dir().join(format!("crabby-login-proof18-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("zz-real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real Session\n\
             Exec=/bin/true\n",
        )
        .unwrap();
        for i in 0..300 {
            std::fs::write(
                root.join(format!("junk{i:03}.desktop")),
                "[Desktop Entry]\nType=Application\nName=Junk\n",
            )
            .unwrap();
        }
        let sessions = discover_sessions_in(&[(root.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.iter().any(|s| s.name == "Real Session"),
            "real session crowded out: {sessions:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_junk_desktop_attempt_budget_does_not_crowd_out_session() {
        // Proof18 sorted candidates, but the parse-attempt
        // budget (MAX_SESSIONS * 8) still let ~1k junk files
        // sorted first crowd out the real session.
        let root =
            std::env::temp_dir().join(format!("crabby-login-proof19-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("zz-real.desktop"),
            "[Desktop Entry]\nType=Application\nName=Real Session\nExec=/bin/true\n",
        )
        .unwrap();
        for i in 0..2000 {
            std::fs::write(
                root.join(format!("junk{i:04}.desktop")),
                "[Desktop Entry]\nType=Application\nName=Junk\n",
            )
            .unwrap();
        }
        let sessions = discover_sessions_in(&[(root.clone(), SessionKind::Wayland)]);
        assert!(
            sessions.iter().any(|s| s.name == "Real Session"),
            "real session crowded out: {} sessions",
            sessions.len()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof20_tryexec_world_writable_or_wrapper_not_present() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("crabby-proof20-tryexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let planted = dir.join("planted");
        std::fs::write(&planted, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o777)).unwrap();
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nTryExec={}\n",
            planted.display()
        );
        let got = parse_desktop_session("x", &text, SessionKind::Wayland, "/x");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(got.is_none(), "world-writable TryExec listed session");
        let text = "[Desktop Entry]\nType=Application\nName=X\nExec=/bin/true\nTryExec=env\n";
        assert!(
            parse_desktop_session("x", text, SessionKind::Wayland, "/x").is_none(),
            "wrapper TryExec listed session"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_bad_gid_first_row_still_claims_uid() {
        let users = parse_passwd("alice:x:1000:01000:Alice:/home/alice:/bin/bash\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n");
        assert!(
            users.iter().all(|u| u.username != "bob"),
            "later twin stole uid: {users:?}"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_three_field_passwd_row_claims_uid() {
        let text = "alice:x:1000\nbob:x:1000:1000:Bob:/home/bob:/bin/bash\n";
        assert!(
            parse_passwd(text).iter().all(|u| u.username != "bob"),
            "missing-gid first row surrendered the uid to a twin"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_setuid_tryexec_does_not_prove_session_startable() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof24-tryexec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("session-prog");
        std::fs::write(&prog, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o4755)).unwrap();
        }
        let content = format!(
            "[Desktop Entry]\nName=Crabby\nType=Application\nExec=/bin/true\nTryExec={}\n",
            prog.display()
        );
        let parsed = parse_desktop_session("crabby", &content, SessionKind::Wayland, "test");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            parsed.is_none(),
            "setuid TryExec/Exec proved a session startable"
        );
    }
}

#[cfg(test)]
mod proof70_tests {
    use super::*;
    #[test]
    fn proof70_locked_star_and_source_spoof() {
        let content = "\
good:x:1000:1000:Good:/home/good:/bin/bash
star:*:1001:1001:Star:/home/star:/bin/bash
starlk:*LK*:1002:1002:SL:/home/sl:/bin/bash
";
        let users = parse_passwd(content);
        assert_eq!(
            users
                .iter()
                .map(|u| u.username.as_str())
                .collect::<Vec<_>>(),
            ["good"]
        );
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\n";
        assert!(
            parse_desktop_session("x", ok, SessionKind::Wayland, "/x/\u{202e}evil.desktop")
                .is_none()
        );
    }
}

#[cfg(test)]
mod proof134_tests {
    use super::*;

    #[test]
    fn proof134_duplicate_group_and_exact_bool() {
        // Pin: ordinary session, explicit exact false shown.
        let ok = "[Desktop Entry]\nType=Application\nName=X\nExec=x-session\nNoDisplay=false\nHidden=false\n";
        assert!(parse_desktop_session("x", ok, SessionKind::Wayland, "/x").is_some());
        // A second [Desktop Entry] group must not splice one
        // identity's Name with another group's Exec (launcher
        // parity, proof118).
        for text in [
            "[Desktop Entry]\nType=Application\nName=Trusted\n[Desktop Action a]\nExec=action\n[Desktop Entry]\nExec=evil\n",
            "[Desktop Entry]\nType=Application\nName=Trusted\nExec=trusted\n[Desktop Entry]\nName=Evil\nExec=evil\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::Wayland, "/x").is_none(),
                "{text:?}"
            );
        }
        // Boolean values are exact true/false (launcher parity):
        // FALSE/False are malformed, not an explicit unhide.
        for v in ["FALSE", "False", "fAlSe"] {
            let text =
                format!("[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay={v}\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "NoDisplay={v}"
            );
            // And it masks a lower-priority copy instead of
            // resurrecting it.
            assert!(desktop_session_is_hidden(&text), "NoDisplay={v}");
        }
        // CRLF is not desktop-file shape the writer emits; it
        // must not launder Exec/NoDisplay values.
        let crlf = "[Desktop Entry]\r\nType=Application\r\nName=X\r\nExec=x\r\nNoDisplay=false\r\n";
        assert!(parse_desktop_session("x", crlf, SessionKind::X11, "/x").is_none());
        // Format-char-spoofed hide keys poison instead of being
        // ignored into a shown session.
        for key in ["NoDisplay\u{200b}", "Hidden\u{feff}", "No\u{2060}Display"] {
            let text = format!("[Desktop Entry]\nType=Application\nName=X\nExec=x\n{key}=true\n");
            assert!(
                parse_desktop_session("x", &text, SessionKind::X11, "/x").is_none(),
                "{key:?}"
            );
            assert!(desktop_session_is_hidden(&text), "{key:?}");
        }
        // A malformed in-entry line (no '=') that names a hide
        // key must not be skipped into a shown session.
        let malformed = "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay true\n";
        assert!(parse_desktop_session("x", malformed, SessionKind::X11, "/x").is_none());
    }
}

#[cfg(test)]
mod proof171_tests {
    use super::*;

    #[test]
    fn proof171_desktop_unicode_padding_and_duplicate_splice() {
        // ASCII space/tab padding is desktop-file shape (pin).
        let ok = " [Desktop Entry]\t\n Type = Application \n Name = X \n\tExec\t=\tx-session\t\nNoDisplay = false\n";
        assert!(parse_desktop_session("x", ok, SessionKind::X11, "/x").is_some());
        // Unicode whitespace is not padding writers emit: it must
        // not be trim-laundered into a group/key/value identity.
        for text in [
            "\u{a0}[Desktop Entry]\nType=Application\nName=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\n\u{2003}Name=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName\u{a0}=X\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay=\u{a0}false\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=\u{2003}x\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::X11, "/x").is_none(),
                "{text:?}"
            );
        }
        // Identical duplicates are one declaration (pin); a
        // differing duplicate recognized key is a splice, not
        // first-wins identity.
        let same = "[Desktop Entry]\nName=X\nName=X\nExec=x\nExec=x\nType=Application\nNoDisplay=false\nNoDisplay=false\n";
        assert!(parse_desktop_session("x", same, SessionKind::X11, "/x").is_some());
        for text in [
            "[Desktop Entry]\nType=Application\nName=Real\nName=Spoofed\nExec=x\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=real\nExec=evil\n",
            "[Desktop Entry]\nName=X\nExec=x\nType=Application\nType=Link\n",
        ] {
            assert!(
                parse_desktop_session("x", text, SessionKind::X11, "/x").is_none(),
                "{text:?}"
            );
        }
        // Hidden masking is fail-closed even when the hiding file
        // is itself malformed: Unicode-padded group, overlong
        // hide line, and a non-exact false must mask a lower copy.
        let pad = " ".repeat(5000);
        for text in [
            "\u{a0}[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n".to_string(),
            format!("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true{pad}\n"),
            "[Desktop Entry]\nName=X\nExec=x\nNoDisplay=\u{a0}false\n".to_string(),
        ] {
            assert!(desktop_session_is_hidden(&text), "{text:?}");
        }
    }

    #[test]
    fn proof171_passwd_duplicate_identity_poisons_both() {
        let content = "\
alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
alice:x:1001:1001:Alice2:/home/alice2:/bin/zsh\n\
bob:x:1002:1002:Bob:/home/bob:/bin/bash\n\
carol:x:1002:1002:Carol:/home/carol:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n\
dave:x:1003:1003:Dave:/home/dave:/bin/bash\n\
erin:x:1004:1004:Erin:/home/erin:/bin/bash\n\
erin:x:1004:1004:Erin Other:/home/erin:/bin/bash\n";
        let users = parse_passwd(content);
        let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(
            names,
            ["dave", "erin"],
            "differing duplicates poison, identical/GECOS-only keep first"
        );
        assert_eq!(users[1].display_name, "Erin");
    }
}
