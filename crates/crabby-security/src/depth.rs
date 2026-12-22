//! Security Center depth: extra read-only probes (SSH server
//! config, SSH key permissions, passwordless sudo, writable PATH
//! entries) and durable state (privacy toggles, agent grants,
//! quarantine registry, hash-chained audit log) under a per-user
//! data directory.
//!
//! Same honesty contract as the rest of the crate: a probe that
//! cannot read its evidence says "not verified", never guesses.
//! Parsers are pure functions over config text so they are tested
//! without touching the host. Persistence writes atomically with
//! `0600` permissions on unix; a tampered audit log fails to load
//! loudly instead of being silently reset (resetting it would
//! destroy exactly the evidence the chain exists to preserve).

use std::path::{Path, PathBuf};

use crate::{AgentPolicy, AuditLog, Category, Check, PrivacySettings, QuarantineStore, Status};

/// Invisible/format characters that can split a keyword for a
/// human reader while the real parser sees a different token
/// (or rejects the file). Their presence in judged config text
/// bars a Protected claim.
fn format_char(c: char) -> bool {
    crate::is_format_char(c)
}

// ------------------------------------------------------------ SSH server

fn sshd_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    // sshd_config: first obtained value wins; `Match` blocks end
    // the global section for our purposes. Keywords are
    // case-insensitive and may use `=` or whitespace.
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once(['=', ' ', '\t']) {
            Some((k, v)) => (k, v.trim_start_matches(['=', ' ', '\t'])),
            None => continue,
        };
        if k.eq_ignore_ascii_case("match") {
            break;
        }
        if k.eq_ignore_ascii_case(key) {
            return Some(v.split_whitespace().next().unwrap_or(""));
        }
    }
    None
}

fn sshd_value_any<'a>(text: &'a str, keys: &[&str]) -> Option<&'a str> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once(['=', ' ', '\t']) {
            Some((k, v)) => (k, v.trim_start_matches(['=', ' ', '\t'])),
            None => continue,
        };
        if k.eq_ignore_ascii_case("match") {
            break;
        }
        if keys.iter().any(|key| k.eq_ignore_ascii_case(key)) {
            return Some(v.split_whitespace().next().unwrap_or(""));
        }
    }
    None
}

/// Judge an sshd_config's global section. `None` text = file not
/// readable / not present; the caller decides which that was.
pub fn check_from_sshd_config(text: Option<&str>, evidence: &str) -> Check {
    let cat = Category::Account;
    if text.is_some_and(|t| t.len() > 1024 * 1024) {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH server config exceeds the bounded parse limit, so remote sign-in settings are not verified.",
            evidence.to_string(), None,
        );
    }
    let Some(text) = text else {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "No readable SSH server config was found, so remote sign-in settings are not verified. If you do not use SSH, confirm the server is off in system settings.",
            evidence.to_string(),
            Some("If SSH is unused, disable the SSH server; if used, prefer key-only sign-in.".into()),
        );
    };
    // An Include processed before these keys wins (first value
    // wins in sshd), and included files are not read here: any
    // Include in the global section makes the effective config
    // unverified rather than Protected.
    let has_include = text
        .lines()
        .take_while(|l| {
            !l.trim()
                .split(['=', ' ', '\t'])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("match"))
        })
        .any(|l| {
            l.trim()
                .split(['=', ' ', '\t'])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("include"))
        });
    if has_include {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH server config includes other files (Include directive) whose settings take precedence and were not evaluated here, so remote sign-in settings are not verified.",
            evidence.to_string(),
            Some("Review the included sshd_config.d files, ideally key-only sign-in with PermitRootLogin prohibit-password.".into()),
        );
    }
    // A Match block can re-enable password auth per user/host;
    // its contents are not evaluated, so it bars Protected.
    let has_match = text.lines().any(|l| {
        l.trim()
            .split(['=', ' ', '\t'])
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("match"))
    });
    // Relevant directives must be syntactically single-valued:
    // `PasswordAuthentication no extra`, a bare first occurrence,
    // or duplicates make the effective config unverified.
    // Alias spellings form one group: KbdInteractive + its
    // deprecated ChallengeResponse alias together are a
    // duplicate, not two independent settings.
    let relevant: &[&[&str]] = &[
        &["PermitRootLogin"],
        &["PasswordAuthentication"],
        &["PermitEmptyPasswords"],
        &[
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ],
        &["PubkeyAuthentication"],
        &["GSSAPIAuthentication"],
        &["HostbasedAuthentication"],
        &["KerberosAuthentication"],
        &["AuthenticationMethods"],
    ];
    let mut malformed_relevant = false;
    for keys in relevant {
        let mut seen = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once(['=', ' ', '\t']) else {
                if keys.iter().any(|key| line.eq_ignore_ascii_case(key)) {
                    malformed_relevant = true;
                }
                continue;
            };
            if k.eq_ignore_ascii_case("match") {
                break;
            }
            if keys.iter().any(|key| k.eq_ignore_ascii_case(key)) {
                seen += 1;
                if v.trim_start_matches(['=', ' ', '\t'])
                    .split_whitespace()
                    .count()
                    != 1
                {
                    malformed_relevant = true;
                }
            }
        }
        if seen > 1 {
            malformed_relevant = true;
        }
    }
    let root = sshd_value(text, "PermitRootLogin");
    let password = sshd_value(text, "PasswordAuthentication");
    let empty_pw = sshd_value(text, "PermitEmptyPasswords");
    // ChallengeResponseAuthentication is the deprecated alias
    // of KbdInteractiveAuthentication, not a separate setting:
    // whichever spelling appears first is the effective value,
    // so an early alias `yes` is not undone by a later `no`.
    let kbd = sshd_value_any(
        text,
        &[
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ],
    );
    let pubkey = sshd_value(text, "PubkeyAuthentication");
    // Alternate sign-in paths bypass the password/pubkey pair:
    // GSSAPI/hostbased/Kerberos, or an AuthenticationMethods
    // list naming anything but publickey alone.
    let alt_auth_off = [
        "GSSAPIAuthentication",
        "HostbasedAuthentication",
        "KerberosAuthentication",
    ]
    .iter()
    .all(|k| sshd_value(text, k).is_none_or(|v| v.eq_ignore_ascii_case("no")))
        && sshd_value(text, "AuthenticationMethods")
            .is_none_or(|v| v.eq_ignore_ascii_case("publickey"));
    let root_bad = matches!(root, Some(v) if v.eq_ignore_ascii_case("yes"));
    let empty_bad = matches!(empty_pw, Some(v) if v.eq_ignore_ascii_case("yes"));
    if root_bad || empty_bad {
        let what = if root_bad {
            "direct root sign-in over SSH is allowed"
        } else {
            "SSH allows empty passwords"
        };
        return Check::new(
            "ssh-server", cat, "SSH server", Status::AtRisk,
            format!("The SSH server config says {what}. Anyone who can reach this device can try to sign in as an administrator."),
            evidence.to_string(),
            Some("Set PermitRootLogin to prohibit-password (or no) and PermitEmptyPasswords to no, then restart sshd.".into()),
        );
    }
    // Keyboard-interactive via PAM is password sign-in by
    // another name even when PasswordAuthentication is off.
    if matches!(kbd, Some(v) if v.eq_ignore_ascii_case("yes"))
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
    {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH password sign-in is off but keyboard-interactive (PAM) sign-in is on, so the account password is still reachable from the network.",
            evidence.to_string(),
            Some("Set KbdInteractiveAuthentication no for key-only sign-in.".into()),
        );
    }
    if matches!(pubkey, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
    {
        return Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH has both password and public-key sign-in disabled in this config; remote sign-in may be impossible or depend on another mechanism not evaluated here.",
            evidence.to_string(),
            Some("Enable PubkeyAuthentication for key-based sign-in.".into()),
        );
    }
    // Protected requires every password path explicitly off:
    // absent KbdInteractiveAuthentication defaults to yes on
    // common OpenSSH builds (PAM password by another name).
    // Directives that decide who may sign in, or run a command
    // at sign-in, are not evaluated here: an AuthorizedKeysCommand
    // or trusted CA can admit keys this check never saw, and a
    // nonstandard AuthorizedKeysFile moves the key list somewhere
    // unvouched. Their presence bars Protected.
    let standard_key_files = [".ssh/authorized_keys", ".ssh/authorized_keys2"];
    // Every token of every AuthorizedKeysFile occurrence must
    // be a standard path, exactly once: a second path (or a
    // second directive) is another key list never vouched for,
    // and first-token judging would call it standard.
    // PermitUserEnvironment likewise must be single-valued.
    // Unicode whitespace is not sshd grammar (space/tab only):
    // a NBSP-indented directive is malformed evidence, never
    // trim-repaired into the judged config.
    let directive_tokens = |key: &str| -> Vec<Vec<&str>> {
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once(['=', ' ', '\t']) else {
                continue;
            };
            if k.eq_ignore_ascii_case("match") {
                break;
            }
            if k.eq_ignore_ascii_case(key) {
                out.push(
                    v.trim_start_matches(['=', ' ', '\t'])
                        .split([' ', '\t'])
                        .filter(|t| !t.is_empty())
                        .collect(),
                );
            }
        }
        out
    };
    let key_file_rows = directive_tokens("AuthorizedKeysFile");
    let key_files_unverified = key_file_rows.len() > 1
        || key_file_rows.iter().any(|tokens| {
            tokens.is_empty()
                || tokens.iter().any(|t| {
                    !standard_key_files.contains(t)
                        && !standard_key_files.iter().any(|f| *t == format!("%h/{f}"))
                })
                || tokens
                    .iter()
                    .enumerate()
                    .any(|(i, t)| tokens[..i].contains(t))
        });
    let permit_env_rows = directive_tokens("PermitUserEnvironment");
    let auth_deciding_unverified = text.chars().any(format_char)
        || text
            .chars()
            .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
        || key_files_unverified
        || permit_env_rows.len() > 1
        || permit_env_rows.iter().any(|tokens| tokens.len() != 1)
        || [
            "AuthorizedKeysCommand",
            "AuthorizedKeysCommandUser",
            "AuthorizedPrincipalsCommand",
            "AuthorizedPrincipalsCommandUser",
            "AuthorizedPrincipalsFile",
            "TrustedUserCAKeys",
            "ForceCommand",
        ]
        .iter()
        .any(|k| sshd_value(text, k).is_some())
        || matches!(sshd_value(text, "PermitUserEnvironment"), Some(v) if !v.eq_ignore_ascii_case("no"));
    let explicitly_key_only = !has_match
        && !auth_deciding_unverified
        && alt_auth_off
        && !malformed_relevant
        && matches!(password, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(kbd, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(empty_pw, Some(v) if v.eq_ignore_ascii_case("no"))
        && matches!(pubkey, Some(v) if v.eq_ignore_ascii_case("yes"))
        && matches!(root, Some(v) if ["no", "prohibit-password", "forced-commands-only"]
            .iter()
            .any(|ok| v.eq_ignore_ascii_case(ok)));
    match password {
        Some(v) if v.eq_ignore_ascii_case("no") && explicitly_key_only => Check::new(
            "ssh-server", cat, "SSH server", Status::Protected,
            "SSH password and keyboard-interactive sign-in are explicitly off, empty passwords are refused, public-key sign-in is on, and direct root password sign-in is not allowed.",
            evidence.to_string(), None,
        ),
        Some(v) if v.eq_ignore_ascii_case("no") => Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH PasswordAuthentication is off, but key-only sign-in is not fully verified: keyboard-interactive, empty-password, public-key, root-login, Match-block, or directive syntax could still allow password sign-in or make the config invalid.",
            evidence.to_string(),
            Some("Set KbdInteractiveAuthentication no, PermitEmptyPasswords no, PubkeyAuthentication yes, and PermitRootLogin prohibit-password (or no); review any Match blocks.".into()),
        ),
        Some(v) if v.eq_ignore_ascii_case("yes") => Check::new(
            "ssh-server", cat, "SSH server", Status::Attention,
            "SSH accepts password sign-in, so the account password is reachable from the network. Key-only sign-in removes password guessing entirely.",
            evidence.to_string(),
            Some("Install an SSH key, then set PasswordAuthentication no.".into()),
        ),
        _ => Check::new(
            "ssh-server", cat, "SSH server", Status::Unknown,
            "The SSH config does not set PasswordAuthentication explicitly; the compiled-in default (usually yes) was not verified, so no claim is made.",
            evidence.to_string(),
            Some("Set PasswordAuthentication explicitly, ideally no with key sign-in.".into()),
        ),
    }
}

// ------------------------------------------------------------ SSH keys

/// Judge `~/.ssh` permissions from observed unix modes.
/// `dir_mode: None` = no `.ssh` directory (nothing to protect).
/// `private_keys` = (file name, mode) for files that look like
/// private keys (not `.pub`, not config/known_hosts).
pub fn check_from_ssh_key_perms(dir_mode: Option<u32>, private_keys: &[(String, u32)]) -> Check {
    let cat = Category::Account;
    let Some(dir_mode) = dir_mode else {
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::Unknown,
            "No ~/.ssh directory was found, so there are no SSH keys to check. That is fine if you do not use SSH keys.",
            "~/.ssh absent".to_string(), None,
        );
    };
    // Type bits, when present, must say what the caller claims:
    // a regular-file mode is not a private directory, a symlink
    // mode is not a key file, and duplicate/empty/spoofed names
    // cannot vouch for distinct key files.
    let dir_type = dir_mode & 0o170000;
    let mut names: Vec<&str> = private_keys.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    if (dir_type != 0 && dir_type != 0o040000)
        || names.windows(2).any(|w| w[0] == w[1])
        || private_keys.iter().any(|(name, mode)| {
            name.is_empty() || name.chars().any(format_char) || {
                let t = mode & 0o170000;
                t != 0 && t != 0o100000
            }
        })
    {
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::Unknown,
            "The observed ~/.ssh entries do not have the file types or distinct names expected of a key directory, so SSH key permissions are not verified.",
            "~/.ssh permission bits".to_string(), None,
        );
    }
    let loose_dir = dir_mode & 0o077 != 0;
    let loose_keys: Vec<String> = private_keys
        .iter()
        .filter(|(_, mode)| mode & 0o077 != 0)
        .map(|(name, _)| crate::sanitize_display(name, 64))
        .collect();
    if loose_dir || !loose_keys.is_empty() {
        let mut parts = Vec::new();
        if loose_dir {
            parts.push(format!("~/.ssh itself is mode {:o}", dir_mode & 0o777));
        }
        if !loose_keys.is_empty() {
            parts.push(format!(
                "private key file(s) readable by others: {}",
                loose_keys.join(", ")
            ));
        }
        return Check::new(
            "ssh-keys", cat, "SSH keys", Status::AtRisk,
            format!("SSH key material is exposed to other local users ({}). A copied private key signs in as you wherever it is accepted.", parts.join("; ")),
            "~/.ssh permission bits".to_string(),
            Some("chmod 700 ~/.ssh and chmod 600 on private key files; rotate any key that was exposed.".into()),
        );
    }
    Check::new(
        "ssh-keys", cat, "SSH keys", Status::Protected,
        format!(
            "~/.ssh is private (mode {:o}) and {} private key file(s) are owner-only. Key passphrases were not checked.",
            dir_mode & 0o777,
            private_keys.len()
        ),
        "~/.ssh permission bits".to_string(), None,
    )
}

/// A login-deciding file in `~/.ssh` (`config`,
/// `authorized_keys`, `known_hosts`) is loose when it is a
/// symlink (its target's directory writability is not vouched
/// for here), owned by someone else (they can rewrite it
/// whatever the mode says), or group/other-writable.
fn ssh_login_file_loose(is_symlink: bool, owner_matches: bool, mode: u32) -> bool {
    is_symlink || !owner_matches || mode & 0o022 != 0
}

#[cfg(unix)]
fn probe_ssh_keys() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let Some(home) = std::env::var_os("HOME") else {
        return check_from_ssh_key_perms(None, &[]);
    };
    let home = PathBuf::from(home);
    let dir = home.join(".ssh");
    let unknown = |why: &str| {
        Check::new(
            "ssh-keys",
            Category::Account,
            "SSH keys",
            Status::Unknown,
            why.to_string(),
            "~/.ssh permission bits".to_string(),
            None,
        )
    };
    // A symlinked or other-owned ~/.ssh is not vouched for: its
    // target owner controls authorized_keys regardless of mode.
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return unknown(
                "~/.ssh is a symlink or not a directory, so SSH key permissions are not verified.",
            );
        }
        Ok(_) => {}
        Err(_) => return check_from_ssh_key_perms(None, &[]),
    }
    let Ok(meta) = std::fs::metadata(&dir) else {
        return check_from_ssh_key_perms(None, &[]);
    };
    {
        use std::os::unix::fs::MetadataExt;
        let home_uid = std::fs::metadata(&home).map(|m| m.uid()).ok();
        if Some(meta.uid()) != home_uid {
            return unknown("~/.ssh is owned by a different user than the home directory, so SSH key permissions are not verified.");
        }
    }
    let mut keys = Vec::new();
    match std::fs::read_dir(&dir) {
        Ok(entries) => {
            let mut count = 0usize;
            for e in entries {
                count += 1;
                if count > 4096 {
                    return unknown(
                        "~/.ssh has too many entries to verify within the bounded probe.",
                    );
                }
                let Ok(e) = e else {
                    return unknown("An entry in ~/.ssh could not be read, so SSH key permissions are not verified.");
                };
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".pub") {
                    continue;
                }
                // authorized_keys/config/known_hosts are not key
                // material, but write access to them is
                // login-equivalent (add a key / ProxyCommand /
                // forged host key). Judge symlink and owner as
                // well as mode: a symlinked or other-owned
                // authorized_keys at mode 644 is still writable
                // by whoever controls the target.
                if matches!(
                    name.as_str(),
                    "config" | "authorized_keys" | "known_hosts" | "known_hosts.old"
                ) {
                    use std::os::unix::fs::MetadataExt;
                    match std::fs::symlink_metadata(e.path()) {
                        Ok(m) if m.is_file() || m.file_type().is_symlink() => {
                            let home_uid = std::fs::metadata(&home).map(|h| h.uid()).ok();
                            let loose = ssh_login_file_loose(
                                m.file_type().is_symlink(),
                                Some(m.uid()) == home_uid,
                                m.permissions().mode(),
                            );
                            if loose {
                                keys.push((name, m.permissions().mode() | 0o077));
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.");
                        }
                    }
                    continue;
                }
                match e.metadata() {
                    Ok(m) if m.is_file() => {
                        use std::os::unix::fs::MetadataExt;
                        let home_uid = std::fs::metadata(&home).map(|h| h.uid()).ok();
                        // A symlinked key is only as private as
                        // its target's directory: a 600 target in
                        // a group/world-writable (or other-owned)
                        // directory can be swapped by others.
                        let target_dir_loose = std::fs::symlink_metadata(e.path())
                            .map(|lm| lm.file_type().is_symlink())
                            .unwrap_or(false)
                            && std::fs::canonicalize(e.path())
                                .ok()
                                .and_then(|target| target.parent().map(|p| p.to_path_buf()))
                                .and_then(|parent| std::fs::metadata(parent).ok())
                                .map(|pm| {
                                    pm.permissions().mode() & 0o022 != 0
                                        || !(pm.uid() == 0 || Some(pm.uid()) == home_uid)
                                })
                                .unwrap_or(true);
                        let mode = if Some(m.uid()) != home_uid || target_dir_loose {
                            m.permissions().mode() | 0o077
                        } else {
                            m.permissions().mode()
                        };
                        keys.push((name, mode));
                    }
                    Ok(m) if m.is_dir() => {
                        // config.d / key subdirectories can hold
                        // login-deciding files this probe does not
                        // read; do not vouch past them.
                        return unknown("~/.ssh contains a subdirectory whose contents were not verified, so SSH key permissions are not verified.");
                    }
                    Ok(_) => {}
                    Err(_) => {
                        return unknown("A file in ~/.ssh could not be stat-ed, so SSH key permissions are not verified.");
                    }
                }
            }
        }
        Err(_) => {
            return unknown("~/.ssh could not be listed, so SSH key permissions are not verified.");
        }
    }
    keys.sort();
    check_from_ssh_key_perms(Some(meta.permissions().mode()), &keys)
}

// ------------------------------------------------------------ sudo

/// Judge sudoers text for passwordless grants. Comments and
/// `Defaults` lines are ignored; a `NOPASSWD:` tag anywhere else
/// is a finding. Unreadable sudoers is the common case
/// unprivileged and is reported as not verified by the caller.
pub fn check_from_sudoers(text: &str, evidence: &str) -> Check {
    let cat = Category::Account;
    // Join line continuations first: a grant split across lines
    // is still a grant.
    if text.len() > 4 * 1024 * 1024 || text.lines().count() > 100_000 {
        return Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The sudoers text exceeds the bounded parse limit, so passwordless grants past the cap are not verified.",
            evidence.to_string(), None,
        );
    }
    let mut logical: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(prev) = logical.last_mut() {
            if prev.ends_with('\\') {
                prev.pop();
                prev.push_str(line.trim());
                continue;
            }
        }
        logical.push(line.to_string());
    }
    let mut grants = Vec::new();
    let mut has_include = false;
    for line in &logical {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Include directives first: the legacy spelling starts
        // with '#', so checking comments first would swallow
        // `#include`/`#includedir` and report Protected over
        // grants that were never read.
        let include_rest = line
            .strip_prefix('#')
            .or_else(|| line.strip_prefix('@'))
            .and_then(|rest| {
                rest.strip_prefix("includedir")
                    .or_else(|| rest.strip_prefix("include"))
            });
        if let Some(rest) = include_rest {
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                has_include = true;
                continue;
            }
        }
        if line.starts_with('#') {
            continue;
        }
        // `Defaults !authenticate` (optionally scoped) is
        // passwordless sudo without any NOPASSWD tag.
        if line.starts_with("Defaults") {
            if line
                .split(|c: char| c.is_whitespace() || c == ',' || c == ':')
                .any(|t| t == "!authenticate")
            {
                grants.push("Defaults !authenticate".to_string());
            }
            continue;
        }
        // Tag colon may be separated by any whitespace
        // (space or tab), not only "NOPASSWD:" / "NOPASSWD :".
        let nopasswd = line
            .match_indices("NOPASSWD")
            .any(|(i, _)| line[i + "NOPASSWD".len()..].trim_start().starts_with(':'));
        if nopasswd {
            // A later PASSWD tag on the same spec re-requires a
            // password for what follows; NOPASSWD scoped to one
            // command is still a finding, just described as such.
            let who = line.split_whitespace().next().unwrap_or("?");
            grants.push(crate::sanitize_display(who, 64));
        }
    }
    if grants.is_empty()
        && text.chars().any(|c| {
            (c != '\n' && format_char(c))
                || (c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
        })
    {
        // A format/control character can split a tag for the
        // reader while sudo rejects (or reads differently) the
        // line: malformed evidence, not verified absence.
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The readable sudoers text contains invisible or control characters, so passwordless-sudo grants are not verified.",
            evidence.to_string(),
            Some("Review with sudo visudo and remove invisible characters.".into()),
        )
    } else if grants.is_empty() && has_include {
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Unknown,
            "The readable sudoers text includes other files whose grants were not evaluated, so passwordless sudo is not verified.",
            evidence.to_string(),
            Some("Review included sudoers files with sudo visudo.".into()),
        )
    } else if grants.is_empty() {
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Protected,
            "No passwordless sudo (NOPASSWD) grants were found in the readable sudoers text. Included files under sudoers.d were checked only when readable.",
            evidence.to_string(), None,
        )
    } else {
        grants.sort();
        grants.dedup();
        Check::new(
            "sudo-nopasswd", cat, "Passwordless sudo", Status::Attention,
            format!(
                "Passwordless sudo is granted to: {}. Any process running as that user can become root without a password prompt.",
                grants.join(", ")
            ),
            evidence.to_string(),
            Some("Remove NOPASSWD unless this is a deliberate, scoped automation grant.".into()),
        )
    }
}

fn probe_sudo() -> Check {
    let mut texts = Vec::new();
    let mut complete = true;
    match crate::read_probe_text(Path::new("/etc/sudoers")) {
        Some(t) => texts.push(t),
        None => complete = false,
    }
    match std::fs::read_dir("/etc/sudoers.d") {
        Ok(entries) => {
            let mut count = 0usize;
            for e in entries {
                count += 1;
                if count > 256 {
                    complete = false;
                    break;
                }
                let Ok(e) = e else {
                    complete = false;
                    continue;
                };
                // sudo ignores names containing '.' or ending '~'.
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains('.') || name.ends_with('~') {
                    continue;
                }
                match crate::read_probe_text(&e.path()) {
                    Some(t) => texts.push(t),
                    None => complete = false,
                }
            }
        }
        Err(_) => complete = false,
    }
    if texts.is_empty() {
        return Check::new(
            "sudo-nopasswd", Category::Account, "Passwordless sudo", Status::Unknown,
            "sudoers is not readable without administrator rights, so passwordless-sudo grants are not verified.",
            "/etc/sudoers unreadable unprivileged".to_string(),
            Some("Review with sudo visudo / sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d.".into()),
        );
    }
    let check = check_from_sudoers(&texts.join("\n"), "/etc/sudoers (+ sudoers.d)");
    if !complete && check.status == Status::Protected {
        // Partial evidence (unreadable main file or drop-ins)
        // must not read as verified absence of grants. A found
        // grant (Attention) still stands.
        return Check::new(
            "sudo-nopasswd", Category::Account, "Passwordless sudo", Status::Unknown,
            "Only part of the sudoers configuration was readable, so passwordless-sudo grants are not verified.",
            "/etc/sudoers (+ sudoers.d, incomplete)".to_string(),
            Some("Review with sudo visudo / sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d.".into()),
        );
    }
    check
}

// ------------------------------------------------------------ PATH

/// Judge PATH entries from observed (entry, mode) pairs; `None`
/// mode = entry does not exist. World-writable or relative/empty
/// entries let another local user plant a command you will run.
pub fn check_from_path_entries(entries: &[(String, Option<u32>)]) -> Check {
    let cat = Category::AppPermissions;
    let mut bad = Vec::new();
    let mut unknown = Vec::new();
    if entries.is_empty() {
        unknown.push("PATH is empty".to_string());
    }
    if entries.len() > 256 {
        unknown.push(format!(
            "PATH has {} entries, past the 256-entry verification cap",
            entries.len()
        ));
    }
    for (entry, mode) in entries.iter().take(256) {
        let shown = crate::sanitize_display(entry, 128);
        if entry.is_empty() || entry == "." {
            bad.push(format!("{shown:?} (current directory)"));
        } else if !entry.starts_with('/')
            || entry.starts_with("//")
            || (entry.len() > 1 && entry.ends_with('/'))
            || entry
                .split('/')
                .skip(1)
                .any(|c| c == "." || c == ".." || c.is_empty())
            || entry.chars().any(format_char)
        {
            bad.push(format!("{shown} (relative or unclean path)"));
        } else if let Some(mode) = mode {
            if mode & 0o022 != 0 {
                bad.push(format!(
                    "{shown} (group/world-writable, mode {:o})",
                    mode & 0o777
                ));
            }
        } else {
            unknown.push(format!("{shown} (does not exist)"));
        }
    }
    if bad.is_empty() && !unknown.is_empty() {
        Check::new(
            "path-writable", cat, "Command search path", Status::Attention,
            format!(
                "Some PATH entries could not be verified: {}. A directory created there later would be searched for commands.",
                unknown.join(", ")
            ),
            "PATH entries + directory permission bits".to_string(),
            Some("Remove nonexistent PATH entries.".into()),
        )
    } else if bad.is_empty() {
        Check::new(
            "path-writable", cat, "Command search path", Status::Protected,
            format!(
                "All {} PATH entries are absolute and none is group/world-writable, so other local users cannot plant commands ahead of system ones.",
                entries.len()
            ),
            "PATH entries + directory permission bits".to_string(), None,
        )
    } else {
        Check::new(
            "path-writable", cat, "Command search path", Status::AtRisk,
            format!(
                "Unsafe PATH entr{}: {}. A planted executable there runs with your rights when you type its name.",
                if bad.len() == 1 { "y" } else { "ies" },
                bad.join(", ")
            ),
            "PATH entries + directory permission bits".to_string(),
            Some("Remove relative/current-directory PATH entries and chmod o-w world-writable PATH directories.".into()),
        )
    }
}

#[cfg(unix)]
fn probe_path() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var("PATH").unwrap_or_default();
    let entries: Vec<(String, Option<u32>)> = path
        .split(':')
        .take(257)
        .map(|e| {
            let mode = std::fs::metadata(e).ok().and_then(|m| {
                if !m.is_dir() {
                    return None;
                }
                use std::os::unix::fs::MetadataExt;
                let home_uid = std::env::var_os("HOME")
                    .and_then(|h| std::fs::metadata(h).ok())
                    .map(|h| h.uid());
                let parent_writable = Path::new(e)
                    .parent()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .is_some_and(|p| p.permissions().mode() & 0o022 != 0);
                let other_owned = !(m.uid() == 0 || Some(m.uid()) == home_uid);
                Some(if parent_writable || other_owned {
                    m.permissions().mode() | 0o022
                } else {
                    m.permissions().mode()
                })
            });
            (e.to_string(), mode)
        })
        .collect();
    check_from_path_entries(&entries)
}

/// Extra Linux probes. Other platforms keep their existing checks;
/// these concepts (sshd_config, sudoers, unix modes) are not
/// claimed there.
pub fn extra_checks_linux() -> Vec<Check> {
    let sshd = crate::read_probe_text(Path::new("/etc/ssh/sshd_config"));
    vec![
        check_from_sshd_config(sshd.as_deref(), "/etc/ssh/sshd_config (global section)"),
        #[cfg(unix)]
        probe_ssh_keys(),
        probe_sudo(),
        #[cfg(unix)]
        probe_path(),
    ]
}

// ------------------------------------------------------------ persistence

/// Per-user state directory: `$CRABBY_SECURITY_HOME`, else
/// `$XDG_DATA_HOME/crabby-security`, else
/// `~/.local/share/crabby-security` (unix), `%APPDATA%` (Windows),
/// `~/Library/Application Support` (macOS). `None` when no home
/// can be determined — the app then runs session-only and says so.
pub fn state_dir() -> Option<PathBuf> {
    // Only clean absolute paths: a relative state dir would put
    // security state wherever the process happened to start.
    fn clean(p: PathBuf) -> Option<PathBuf> {
        (p.is_absolute() && !p.components().any(|c| c == std::path::Component::ParentDir))
            .then_some(p)
    }
    if let Some(dir) = std::env::var_os("CRABBY_SECURITY_HOME") {
        if !dir.is_empty() {
            return clean(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|d| !d.is_empty())
            .and_then(|d| clean(PathBuf::from(d).join("crabby-security")))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .and_then(|h| {
                clean(PathBuf::from(h).join("Library/Application Support/crabby-security"))
            })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                if let Some(p) = clean(PathBuf::from(xdg).join("crabby-security")) {
                    return Some(p);
                }
            }
        }
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .and_then(|h| clean(PathBuf::from(h).join(".local/share/crabby-security")))
    }
}

#[derive(Clone, Debug)]
pub struct PersistedState {
    pub privacy: PrivacySettings,
    pub policy: AgentPolicy,
    pub quarantine: QuarantineStore,
    pub audit: AuditLog,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            privacy: PrivacySettings::new(),
            policy: AgentPolicy::new(),
            quarantine: QuarantineStore::new(),
            audit: AuditLog::new(),
        }
    }
}

/// Per-file load caps. Privacy/policy are a handful of lines;
/// the quarantine registry and audit log get generous but finite
/// room. A file over its cap is a load error, never a silent
/// reset — and because the app runs session-only on a load
/// error, an oversized/corrupt file is never overwritten.
const MAX_PRIVACY_BYTES: u64 = 64 * 1024;
const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_QUARANTINE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_AUDIT_BYTES: u64 = 16 * 1024 * 1024;

fn read_state_text(dir: &Path, name: &str, cap: u64) -> Result<Option<String>, String> {
    match crate::read_bounded(&dir.join(name), cap)? {
        None => Ok(None),
        Some(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| {
            format!(
                "{name} in {} is not valid UTF-8; refusing to load or overwrite it",
                dir.display()
            )
        }),
    }
}

/// Strict privacy-file validation for load. `apply_serialized`
/// stays lenient for in-memory use, but a persisted file with a
/// malformed line, an unknown toggle id, a bad value, or an
/// attempt to flip a locked toggle is corrupt/tampered:
/// loading it leniently and saving later would silently destroy
/// the original. Refuse instead (the app then runs
/// session-only and overwrites nothing).
fn validate_privacy_text(state: &PersistedState, text: &str) -> Result<(), String> {
    // Exact writer grammar only (header, every toggle in
    // writer order, `id=0|1`, LF endings, one final LF): a
    // partial/padded/CRLF/reordered file was not written by
    // save(), and loading it leniently then saving would
    // silently destroy the original. Refuse instead.
    let corrupt = || {
        "corrupt privacy.txt (not exact writer grammar); refusing to load or overwrite it"
            .to_string()
    };
    let mut lines = text.split('\n');
    if lines.next() != Some("# crabby-security privacy v1") {
        return Err(corrupt());
    }
    for toggle in &state.privacy.toggles {
        let line = lines.next().ok_or_else(corrupt)?;
        let value = line
            .strip_prefix(toggle.id)
            .and_then(|rest| rest.strip_prefix('='))
            .ok_or_else(corrupt)?;
        let enabled = match value {
            "1" => true,
            "0" => false,
            _ => return Err(corrupt()),
        };
        if toggle.locked && enabled != toggle.enabled {
            return Err(
                "privacy.txt tries to flip a locked toggle; refusing to load or overwrite it"
                    .into(),
            );
        }
    }
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(corrupt());
    }
    Ok(())
}

/// Exclusive save lock for [`PersistedState::save`]: a
/// `create_new` `.save.lock` file held across the
/// verify-then-rename sequence so two writers cannot
/// interleave generations (each passing the prefix check
/// against the same on-disk state, then renaming over each
/// other). A pre-existing lock — live writer or crash
/// leftover — refuses the save and is never stolen or
/// removed by the refused writer; the error names the file
/// so an operator can clear a proven-stale lock by hand.
/// The holder removes its own lock on drop, success or not.
struct SaveLock {
    path: PathBuf,
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

impl SaveLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        use std::io::Write;
        let path = dir.join(".save.lock");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                let _ = writeln!(file, "pid {}", std::process::id());
                #[cfg(unix)]
                let identity = {
                    use std::os::unix::fs::MetadataExt;
                    file.metadata().ok().map(|m| (m.dev(), m.ino()))
                };
                Ok(Self {
                    path,
                    #[cfg(unix)]
                    identity,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "security state save lock {} already exists (another writer, or a stale lock from a crashed save); refusing to overwrite state until it is cleared",
                path.display()
            )),
            Err(e) => Err(format!(
                "cannot create security state save lock {}: {e}",
                path.display()
            )),
        }
    }
}

impl Drop for SaveLock {
    fn drop(&mut self) {
        // Remove only the lock we created: if an operator
        // cleared it and another writer acquired its own at
        // the same path, deleting by path would strip that
        // writer's exclusion mid-save.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ours = match (self.identity, std::fs::metadata(&self.path)) {
                (Some((dev, ino)), Ok(m)) => m.dev() == dev && m.ino() == ino,
                _ => false,
            };
            if !ours {
                return;
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl PersistedState {
    /// Load state from `dir`. Missing files = defaults for that
    /// piece. A present file that is oversized, a symlink, not
    /// UTF-8, or corrupt (audit chain, quarantine registry,
    /// agent policy, or privacy — including unknown toggles and
    /// locked-toggle flips) is an error, never a silent reset:
    /// the caller runs session-only and overwrites nothing.
    pub fn load(dir: &Path) -> Result<Self, String> {
        if std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(false)
        {
            return Err(format!(
                "state directory {} is not a real directory; refusing to load security state from it",
                dir.display()
            ));
        }
        let mut state = Self::default();
        if let Some(text) = read_state_text(dir, "privacy.txt", MAX_PRIVACY_BYTES)? {
            validate_privacy_text(&state, &text)?;
            state.privacy.apply_serialized(&text);
        }
        if let Some(text) = read_state_text(dir, "agent-policy.txt", MAX_POLICY_BYTES)? {
            state.policy = AgentPolicy::parse_serialized(&text)?;
        }
        if let Some(text) = read_state_text(dir, "quarantine.txt", MAX_QUARANTINE_BYTES)? {
            state.quarantine = QuarantineStore::parse(&text)?;
        }
        // Remember where held bytes must live so
        // restore/delete/verify can refuse registry entries
        // pointing outside the quarantine directory.
        state.quarantine.quarantine_dir = Some(Self::quarantine_dir(dir));
        if let Some(text) = read_state_text(dir, "audit.txt", MAX_AUDIT_BYTES)? {
            // AuditLog::parse verifies the hash chain.
            state.audit = AuditLog::parse(&text)
                .map_err(|e| format!("audit log in {} failed verification: {e}", dir.display()))?;
        }
        // Head anchor: the hash chain alone cannot detect tail
        // truncation (deleting the newest entries). The anchor
        // records (count, last hash) at save time; a mismatch is
        // tamper/corruption. Absent anchor = legacy state, still
        // loaded (chain-verified) and anchored on next save.
        // This detects truncation by anything that does not also
        // rewrite the anchor; it is not a MAC and is not claimed
        // as one.
        let head_text = read_state_text(dir, "audit-head.txt", 4096)?;
        if head_text.is_none() && !state.audit.entries().is_empty() {
            // Deleting the anchor must not make tail truncation
            // load as legacy state and then re-anchor silently.
            return Err(
                "audit log is present without its head anchor; refusing to load or overwrite it"
                    .into(),
            );
        }
        if let Some(head) = head_text {
            // Writer-canonical anchor only ("<count> <hash>\n",
            // canonical count): "+0 genesis" or extra whitespace
            // shapes were not written by save().
            let mut parts = head.split_whitespace();
            let count: usize = parts
                .next()
                .and_then(crate::parse_u64_canonical)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| "corrupt audit-head.txt; refusing to load".to_string())?;
            let hash = parts.next().unwrap_or("");
            if parts.next().is_some() || head != format!("{count} {hash}\n") {
                return Err("corrupt audit-head.txt; refusing to load".into());
            }
            let actual_hash = state
                .audit
                .entries()
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or("genesis");
            if count != state.audit.entries().len() || hash != actual_hash {
                return Err(
                    "audit log does not match its head anchor (truncated or tampered); refusing to load or overwrite it"
                        .into(),
                );
            }
        }
        Ok(state)
    }

    /// Save all state files. Every file is first staged to
    /// a unique `create_new` `0600` temp (written + fsynced);
    /// only when all staged successfully are they renamed
    /// over the live files, then the directory is fsynced. A
    /// staging failure therefore changes nothing on disk. The
    /// rename phase itself is still sequential — a failure
    /// part-way through it can leave a mixed generation — but
    /// each individual file is always whole, and the audit
    /// chain / parsers verify on next load rather than trusting
    /// a torn set. There is no multi-file transaction here and
    /// none is claimed.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        // Refuse to persist an incoherent generation the next
        // load would reject (public fields can smuggle a
        // non-delegable grant, a flipped locked toggle, or a
        // malformed quarantine entry past the mutators): saving
        // it would overwrite good state with unloadable state.
        {
            let defaults = Self::default();
            if self.privacy.toggles.len() != defaults.privacy.toggles.len() {
                return Err("refusing to save privacy state with missing/extra toggles".into());
            }
            validate_privacy_text(&defaults, &self.privacy.serialize())
                .map_err(|e| format!("refusing to save incoherent privacy state: {e}"))?;
            let mut scopes = Vec::new();
            for permission in &self.policy.permissions {
                if scopes.contains(&permission.scope) {
                    return Err("refusing to save agent policy with duplicate scopes".into());
                }
                scopes.push(permission.scope);
            }
            AgentPolicy::parse_serialized(&self.policy.serialize())
                .map_err(|e| format!("refusing to save incoherent agent policy: {e}"))?;
            QuarantineStore::parse(&self.quarantine.serialize())
                .map_err(|e| format!("refusing to save incoherent quarantine registry: {e}"))?;
        }
        if std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "state directory {} is a symlink; refusing to write security state through it",
                dir.display()
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            // Only chmod a real directory: following a symlinked
            // state dir to chmod its target would be a surprise.
            let is_real_dir = std::fs::symlink_metadata(dir)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
            if is_real_dir {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("cannot make {} private: {e}", dir.display()))?;
            }
        }
        let _save_lock = SaveLock::acquire(dir)?;
        // Never clobber state this writer did not load: if the
        // on-disk generation fails verification, overwriting it
        // would destroy exactly the evidence load refuses to
        // reset; if its audit chain is not a prefix of ours,
        // another writer saved since we loaded and this save
        // would roll the audit (and grants/privacy) back.
        // The save lock is held across this check and the
        // renames below, so no cooperating writer can
        // interleave between verification and replacement.
        match Self::load(dir) {
            Ok(existing) => {
                let on_disk: Vec<&str> = existing
                    .audit
                    .entries()
                    .iter()
                    .map(|e| e.hash.as_str())
                    .collect();
                let ours: Vec<&str> = self
                    .audit
                    .entries()
                    .iter()
                    .map(|e| e.hash.as_str())
                    .collect();
                if ours.len() < on_disk.len() || ours[..on_disk.len()] != on_disk[..] {
                    return Err(
                        "security state on disk has audit entries this writer did not load; refusing to overwrite it (reload and retry)"
                            .into(),
                    );
                }
            }
            Err(e) => {
                return Err(format!(
                    "existing security state failed verification ({e}); refusing to overwrite it"
                ));
            }
        }
        // Refuse to persist a broken chain over good evidence.
        self.audit
            .verify()
            .map_err(|e| format!("refusing to save unverified audit log: {e}"))?;
        let head = format!(
            "{} {}\n",
            self.audit.entries().len(),
            self.audit
                .entries()
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or("genesis")
        );
        // Audit evidence lands before grants/privacy so a
        // part-way rename failure cannot persist new grants
        // without the corresponding audit generation.
        let files: [(PathBuf, String); 5] = [
            (dir.join("audit.txt"), self.audit.serialize()),
            (dir.join("audit-head.txt"), head),
            (dir.join("quarantine.txt"), self.quarantine.serialize()),
            (dir.join("privacy.txt"), self.privacy.serialize()),
            (dir.join("agent-policy.txt"), self.policy.serialize()),
        ];
        // Preflight load caps: never overwrite good state with a
        // generation the next load would reject as oversized.
        let caps = [
            MAX_AUDIT_BYTES,
            4096,
            MAX_QUARANTINE_BYTES,
            MAX_PRIVACY_BYTES,
            MAX_POLICY_BYTES,
        ];
        for ((path, text), cap) in files.iter().zip(caps) {
            if text.len() as u64 > cap {
                return Err(format!(
                    "refusing to save {}: {} bytes exceeds the {cap}-byte load cap; prior state untouched",
                    path.display(),
                    text.len()
                ));
            }
        }
        if self.audit.entries().len() > crate::MAX_AUDIT_ENTRIES
            || self.quarantine.entries.len() > 100_000
        {
            return Err("refusing to save state past entry caps; prior state untouched".into());
        }
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (path, text) in &files {
            match crate::stage_private_temp(path, text.as_bytes()) {
                Ok(tmp) => staged.push((tmp, path.clone())),
                Err(e) => {
                    for (tmp, _) in &staged {
                        let _ = std::fs::remove_file(tmp);
                    }
                    return Err(e);
                }
            }
        }
        let mut renamed = 0usize;
        for (tmp, path) in &staged {
            if let Err(e) = std::fs::rename(tmp, path) {
                for (tmp, _) in &staged[renamed..] {
                    let _ = std::fs::remove_file(tmp);
                }
                return Err(format!(
                    "cannot replace {}: {e} ({renamed} of {} state files already updated; each file is whole, next load verifies)",
                    path.display(),
                    staged.len()
                ));
            }
            renamed += 1;
        }
        crate::sync_parent_dir(&dir.join("privacy.txt"))
    }

    /// Where quarantined bytes live: inside the state dir, not a
    /// shared temp folder other users can browse.
    pub fn quarantine_dir(dir: &Path) -> PathBuf {
        dir.join("quarantine")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentScope;

    #[test]
    fn sshd_config_judgements() {
        let hard = "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(hard), "t").status,
            Status::Protected
        );
        let pw = "PasswordAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(pw), "t").status,
            Status::Attention
        );
        let root = "PermitRootLogin yes\nPasswordAuthentication no\n";
        assert_eq!(
            check_from_sshd_config(Some(root), "t").status,
            Status::AtRisk
        );
        // A Match block can re-enable password auth per user;
        // it bars Protected even when globals are key-only.
        let tricky = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\nMatch User bob\n  PasswordAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(tricky), "t").status,
            Status::Attention
        );
        let unset = "Port 22\n";
        assert_eq!(
            check_from_sshd_config(Some(unset), "t").status,
            Status::Unknown
        );
        assert_eq!(check_from_sshd_config(None, "t").status, Status::Unknown);
    }

    #[test]
    fn ssh_key_and_path_and_sudo_judgements() {
        assert_eq!(
            check_from_ssh_key_perms(Some(0o700), &[("id_ed25519".into(), 0o600)]).status,
            Status::Protected
        );
        assert_eq!(
            check_from_ssh_key_perms(Some(0o755), &[]).status,
            Status::AtRisk
        );
        assert_eq!(
            check_from_ssh_key_perms(Some(0o700), &[("id_rsa".into(), 0o644)]).status,
            Status::AtRisk
        );
        assert_eq!(check_from_ssh_key_perms(None, &[]).status, Status::Unknown);

        let ok = vec![
            ("/usr/bin".to_string(), Some(0o755)),
            ("/home/u/.local/bin".to_string(), Some(0o700)),
        ];
        assert_eq!(check_from_path_entries(&ok).status, Status::Protected);
        for bad in [
            vec![(".".to_string(), Some(0o755))],
            vec![("bin".to_string(), Some(0o755))],
            vec![("/tmp/tools".to_string(), Some(0o777))],
            vec![("".to_string(), None)],
        ] {
            assert_eq!(
                check_from_path_entries(&bad).status,
                Status::AtRisk,
                "{bad:?}"
            );
        }

        assert_eq!(
            check_from_sudoers("root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n", "t").status,
            Status::Protected
        );
        let np = check_from_sudoers("alice ALL=(ALL) NOPASSWD: ALL\n", "t");
        assert_eq!(np.status, Status::Attention);
        assert!(np.detail.contains("alice"));
        // Comments mentioning NOPASSWD are not grants.
        assert_eq!(
            check_from_sudoers("# NOPASSWD: was removed\n", "t").status,
            Status::Protected
        );
    }

    #[test]
    fn persisted_state_roundtrip_and_tamper_refusal() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Empty dir = defaults, deny-by-default.
        let state = PersistedState::load(&dir).unwrap();
        assert_eq!(state.policy.granted_count(), 0);

        let mut state = PersistedState::default();
        state.privacy.set("agent-api", true).unwrap();
        state
            .policy
            .set_granted(AgentScope::ReadStatus, true)
            .unwrap();
        state
            .audit
            .append_local("security.test", "target", "detail");
        state.save(&dir).unwrap();

        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        // Locked promise survives persistence.
        assert!(!loaded.privacy.get("telemetry").unwrap().enabled);
        assert!(loaded.policy.is_granted(AgentScope::ReadStatus));
        assert_eq!(loaded.audit.entries().len(), 1);
        loaded.audit.verify().unwrap();

        // Tampering with the audit file is a load error, not a reset.
        let audit_path = dir.join("audit.txt");
        let text = std::fs::read_to_string(&audit_path).unwrap();
        std::fs::write(&audit_path, text.replace("detail", "forged")).unwrap();
        assert!(PersistedState::load(&dir).is_err());

        // A persisted non-delegable grant is refused on load.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("agent-policy.txt"),
            "# crabby-security agent-policy v1\nsecurity.permissions.change=1\n",
        )
        .unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_planted_temp_symlinks_not_followed() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"important").unwrap();
        // Plant symlinks at every predictable temp name the old
        // writer used, plus the destination names.
        for name in [
            "privacy.tmp",
            "agent-policy.tmp",
            "quarantine.tmp",
            "audit.tmp",
        ] {
            std::os::unix::fs::symlink(&victim, dir.join(name)).unwrap();
        }
        let mut state = PersistedState::default();
        state.privacy.set("agent-api", true).unwrap();
        state.save(&dir).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"important");
        for name in [
            "privacy.txt",
            "agent-policy.txt",
            "quarantine.txt",
            "audit.txt",
        ] {
            let md = std::fs::symlink_metadata(dir.join(name)).unwrap();
            assert!(md.is_file() && !md.file_type().is_symlink(), "{name}");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(md.permissions().mode() & 0o777, 0o600, "{name}");
        }
        let loaded = PersistedState::load(&dir).unwrap();
        assert!(loaded.privacy.get("agent-api").unwrap().enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_state_oversized_and_corrupt_refused_not_clobbered() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Oversized privacy file: load error, bytes untouched.
        let big = vec![b'x'; (MAX_PRIVACY_BYTES + 1) as usize];
        std::fs::write(dir.join("privacy.txt"), &big).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        assert_eq!(std::fs::read(dir.join("privacy.txt")).unwrap(), big);
        std::fs::remove_file(dir.join("privacy.txt")).unwrap();

        // Corrupt privacy variants: malformed, unknown toggle,
        // bad value, locked-toggle flip. Each is a load error
        // and the file is left exactly as found.
        for text in [
            "not-a-setting\n",
            "future-toggle=1\n",
            "agent-api=maybe\n",
            "telemetry=1\n",
            "audit-logging=0\n",
        ] {
            std::fs::write(dir.join("privacy.txt"), text).unwrap();
            assert!(PersistedState::load(&dir).is_err(), "{text:?}");
            assert_eq!(
                std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
                text
            );
        }
        std::fs::remove_file(dir.join("privacy.txt")).unwrap();

        // Oversized audit/quarantine/policy files likewise.
        for (name, cap) in [
            ("audit.txt", MAX_AUDIT_BYTES),
            ("quarantine.txt", MAX_QUARANTINE_BYTES),
            ("agent-policy.txt", MAX_POLICY_BYTES),
        ] {
            let big = vec![b'y'; (cap + 1) as usize];
            std::fs::write(dir.join(name), &big).unwrap();
            assert!(PersistedState::load(&dir).is_err(), "{name}");
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), big, "{name}");
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn persisted_state_symlink_state_file_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-depth-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = dir.join("elsewhere.txt");
        std::fs::write(&elsewhere, "agent-api=1\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("privacy.txt")).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            "agent-api=1\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn sshd_include_not_protected() {
        let text = "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\n";
        assert_eq!(
            check_from_sshd_config(Some(text), "ev").status,
            Status::Unknown
        );
    }

    #[test]
    fn sshd_kbd_interactive_is_password_path() {
        let text =
            "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nPermitRootLogin no\n";
        assert_eq!(
            check_from_sshd_config(Some(text), "ev").status,
            Status::Attention
        );
    }

    #[test]
    fn sudoers_continuation_and_include() {
        let text = "alice ALL=(ALL) \\\n    NOPASSWD: ALL\n";
        assert_eq!(check_from_sudoers(text, "ev").status, Status::Attention);
        assert_eq!(
            check_from_sudoers("@includedir /etc/sudoers.d\n", "ev").status,
            Status::Unknown
        );
    }

    #[test]
    fn path_group_writable_and_missing() {
        let entries = vec![("/usr/bin".to_string(), Some(0o40775))];
        assert_eq!(check_from_path_entries(&entries).status, Status::AtRisk);
        let entries = vec![("/nope/bin".to_string(), None)];
        assert_eq!(check_from_path_entries(&entries).status, Status::Attention);
        assert_eq!(check_from_path_entries(&[]).status, Status::Attention);
    }

    #[test]
    fn audit_head_anchor_detects_truncation() {
        let dir = std::env::temp_dir().join(format!("crabby-depth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = PersistedState::default();
        state
            .audit
            .append("a", "act", "t", &crate::Decision::Allow, "ok");
        state
            .audit
            .append("a", "act", "t", &crate::Decision::Allow, "ok2");
        state.save(&dir).unwrap();
        assert!(
            PersistedState::load(&dir).is_ok(),
            "{:?}",
            PersistedState::load(&dir).err()
        );
        // Truncate newest audit entry; anchor must catch it.
        let audit_path = dir.join("audit.txt");
        let text = std::fs::read_to_string(&audit_path).unwrap();
        let kept: Vec<&str> = text.lines().take(2).collect();
        std::fs::write(&audit_path, kept.join("\n") + "\n").unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sshd_absent_kbd_and_malformed_not_protected() {
        for text in [
            // KbdInteractive absent defaults to yes (PAM).
            "PasswordAuthentication no\nPermitRootLogin no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n",
            "PasswordAuthentication no extra\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "PasswordAuthentication\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "PasswordAuthentication no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(text), "ev").status,
                Status::Protected,
                "{text}"
            );
        }
    }

    #[test]
    fn sudo_defaults_no_authenticate_and_path_cap() {
        assert_eq!(
            check_from_sudoers("Defaults !authenticate\n", "ev").status,
            Status::Attention
        );
        assert_eq!(
            check_from_sudoers("Defaults:alice !authenticate\n", "ev").status,
            Status::Attention
        );
        let mut entries: Vec<(String, Option<u32>)> = (0..256)
            .map(|i| (format!("/usr/bin{i}"), Some(0o755)))
            .collect();
        entries.push(("/tmp/evil".into(), Some(0o777)));
        assert_ne!(check_from_path_entries(&entries).status, Status::Protected);
    }

    #[test]
    fn proof26_sshd_alias_first_wins_and_sudoers_hash_include() {
        // ChallengeResponseAuthentication is the deprecated alias
        // of KbdInteractiveAuthentication: first obtained wins, so
        // an early `yes` is not undone by a later `no` under the
        // modern name (and vice versa the pair is a duplicate).
        for text in [
            "ChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no\nPasswordAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
            "KbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPasswordAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\nPermitRootLogin no\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(text), "ev").status,
                Status::Protected,
                "{text}"
            );
        }
        // Legacy sudoers include directives start with '#', which
        // must not be swallowed as a comment.
        for text in [
            "#include /etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
            "#includedir /etc/sudoers.d\nroot ALL=(ALL) ALL\n",
            "@include /etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
        ] {
            assert_eq!(
                check_from_sudoers(text, "ev").status,
                Status::Unknown,
                "{text}"
            );
        }
        assert_eq!(
            check_from_sudoers("# NOPASSWD: was removed\nroot ALL=(ALL) ALL\n", "ev").status,
            Status::Protected
        );
    }

    #[test]
    fn proof26_ssh_login_files_symlink_or_foreign_owner_loose() {
        assert!(ssh_login_file_loose(true, true, 0o644));
        assert!(ssh_login_file_loose(false, false, 0o600));
        assert!(ssh_login_file_loose(false, true, 0o664));
        assert!(!ssh_login_file_loose(false, true, 0o644));
        assert!(!ssh_login_file_loose(false, true, 0o600));
    }

    #[test]
    fn proof26_persisted_save_refuses_stale_or_corrupt_clobber() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof26-clobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut first = PersistedState::default();
        first.audit.append_local("act", "t", "one");
        first.save(&dir).unwrap();
        let mut stale = PersistedState::load(&dir).unwrap();
        let mut newer = PersistedState::load(&dir).unwrap();
        newer.audit.append_local("act", "t", "two");
        newer.save(&dir).unwrap();
        // The stale writer must not roll the audit back to one
        // entry (or resurrect the grants/privacy it loaded).
        stale.privacy.set("agent-api", true).unwrap();
        assert!(stale.save(&dir).is_err(), "stale save must refuse");
        let loaded = PersistedState::load(&dir).unwrap();
        assert_eq!(loaded.audit.entries().len(), 2);
        assert!(!loaded.privacy.get("agent-api").unwrap().enabled);
        // Nor may a fresh default state overwrite corrupt state
        // that load would refuse: that destroys the evidence.
        std::fs::write(dir.join("privacy.txt"), "not-a-setting\n").unwrap();
        assert!(PersistedState::default().save(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
            "not-a-setting\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_anchor_deletion_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-depth-anchor-del-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = PersistedState::default();
        state.audit.append_local("act", "t", "ok");
        state.save(&dir).unwrap();
        std::fs::remove_file(dir.join("audit-head.txt")).unwrap();
        assert!(PersistedState::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof31_persisted_save_lock_refuses_concurrent_writer() {
        let dir = std::env::temp_dir().join(format!("crabby-proof31-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Another writer holds the save lock: this save must
        // refuse rather than interleave generations, and must
        // not steal/remove the other writer's lock.
        std::fs::write(dir.join(".save.lock"), "pid 999999\n").unwrap();
        let mut state = PersistedState::default();
        state.audit.append_local("act", "t", "one");
        assert!(state.save(&dir).is_err(), "locked save must refuse");
        assert!(!dir.join("audit.txt").exists(), "nothing written");
        assert_eq!(
            std::fs::read_to_string(dir.join(".save.lock")).unwrap(),
            "pid 999999\n"
        );
        // Once released, save succeeds and cleans its own lock.
        std::fs::remove_file(dir.join(".save.lock")).unwrap();
        state.save(&dir).unwrap();
        assert!(!dir.join(".save.lock").exists(), "own lock removed");
        assert_eq!(PersistedState::load(&dir).unwrap().audit.entries().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof32_save_lock_drop_never_removes_replaced_lock() {
        let dir =
            std::env::temp_dir().join(format!("crabby-security-proof32-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock = SaveLock::acquire(&dir).unwrap();
        // Operator clears our lock and another writer acquires
        // its own at the same path: our drop must not delete
        // the other writer's lock.
        std::fs::remove_file(dir.join(".save.lock")).unwrap();
        std::fs::write(dir.join(".save.lock"), "pid other\n").unwrap();
        drop(lock);
        assert_eq!(
            std::fs::read_to_string(dir.join(".save.lock")).unwrap(),
            "pid other\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof58_sudoers_nopasswd_tab_colon_is_grant() {
        assert_eq!(
            check_from_sudoers("alice ALL=(ALL) NOPASSWD\t: ALL\n", "t").status,
            Status::Attention
        );
    }
    #[test]
    fn proof58_sshd_alternate_auth_not_key_only_protected() {
        let hard = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        for extra in [
            "GSSAPIAuthentication yes\n",
            "HostbasedAuthentication yes\n",
            "AuthenticationMethods password\n",
            "AuthenticationMethods publickey,password\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(&format!("{hard}{extra}")), "t").status,
                Status::Protected,
                "{extra}"
            );
        }
        assert_eq!(check_from_sshd_config(Some(&format!("{hard}GSSAPIAuthentication no\nHostbasedAuthentication no\nAuthenticationMethods publickey\n")), "t").status, Status::Protected);
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;

    const HARD: &str = "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";

    #[test]
    fn proof73_sshd_auth_deciding_directives_bar_protected() {
        // Directives that decide who may sign in (or run a command
        // at sign-in) are not evaluated here, so their presence
        // must bar a Protected claim over the password settings.
        for extra in [
            "AuthorizedKeysCommand /tmp/keys.sh\n",
            "AuthorizedKeysCommandUser nobody\n",
            "TrustedUserCAKeys /tmp/ca.pub\n",
            "AuthorizedPrincipalsFile /tmp/principals\n",
            "AuthorizedKeysFile /tmp/keys\n",
            "PermitUserEnvironment yes\n",
            "ForceCommand /tmp/forced\n",
        ] {
            assert_ne!(
                check_from_sshd_config(Some(&format!("{HARD}{extra}")), "t").status,
                Status::Protected,
                "{extra}"
            );
        }
        // The standard key file location stays Protected.
        assert_eq!(
            check_from_sshd_config(
                Some(&format!("{HARD}AuthorizedKeysFile .ssh/authorized_keys\n")),
                "t"
            )
            .status,
            Status::Protected
        );
    }

    #[test]
    fn proof73_sudoers_format_char_split_is_not_protected() {
        // A format character inside the tag makes the config
        // malformed for sudo; it must not read as verified
        // absence of passwordless grants.
        for text in [
            "alice ALL=(ALL) NOPASSWD\u{200b}: ALL\n",
            "alice ALL=(ALL) NOPASSWD\u{e0041}: ALL\n",
            "Defaults !auth\u{3164}enticate\n",
        ] {
            assert_ne!(
                check_from_sudoers(text, "t").status,
                Status::Protected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn proof73_path_unclean_absolute_entries_are_not_protected() {
        for entry in [
            "//server/bin",
            "/usr/bin/",
            "/usr/./bin",
            "/usr/../bin",
            "/usr//bin",
            "/usr/bi\u{200b}n",
            "/usr/bin\u{3164}",
        ] {
            assert_ne!(
                check_from_path_entries(&[(entry.to_string(), Some(0o755))]).status,
                Status::Protected,
                "{entry:?}"
            );
        }
        assert_eq!(
            check_from_path_entries(&[("/usr/bin".to_string(), Some(0o755))]).status,
            Status::Protected
        );
    }

    #[test]
    fn proof73_ssh_key_type_bits_and_duplicate_names() {
        // A regular-file mode is not a private directory, and a
        // duplicated key name cannot vouch for two files.
        assert_ne!(
            check_from_ssh_key_perms(Some(0o100700), &[("id".into(), 0o600)]).status,
            Status::Protected
        );
        assert_ne!(
            check_from_ssh_key_perms(Some(0o700), &[("id".into(), 0o600), ("id".into(), 0o600)])
                .status,
            Status::Protected
        );
        assert_ne!(
            check_from_ssh_key_perms(Some(0o700), &[("".into(), 0o600)]).status,
            Status::Protected
        );
        // Real stat modes (with type bits) still pass.
        assert_eq!(
            check_from_ssh_key_perms(Some(0o40700), &[("id".into(), 0o100600)]).status,
            Status::Protected
        );
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-security-proof87-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn proof87_save_refuses_incoherent_self_state() {
        // Non-delegable grant smuggled into the public vec: save
        // must not persist a generation the next load rejects.
        let dir = temp_dir("policy");
        let mut state = PersistedState::default();
        state.policy.permissions.push(crate::AgentPermission {
            scope: crate::AgentScope::ChangePermissions,
            granted: true,
            expires_at_unix: None,
        });
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("agent-policy.txt").exists());

        // Locked privacy toggle flipped via public fields.
        let dir = temp_dir("privacy");
        let mut state = PersistedState::default();
        state.privacy.toggles[0].enabled = true;
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("privacy.txt").exists());

        // Quarantine entry the registry parser would reject.
        let dir = temp_dir("quarantine");
        let mut state = PersistedState::default();
        state.quarantine.entries.push(crate::QuarantineEntry {
            id: 1,
            original_path: PathBuf::from("/tmp/a"),
            stored_path: None,
            sha256: "not-a-hash".into(),
            size: 1,
            reason: "fixture".into(),
            quarantined_unix: 1,
            state: crate::QuarantineState::Held,
        });
        assert!(state.save(&dir).is_err());
        assert!(!dir.join("quarantine.txt").exists());
    }

    #[test]
    fn proof87_audit_head_noncanonical_count_refused() {
        let dir = temp_dir("head");
        let state = PersistedState::default();
        state.save(&dir).unwrap();
        std::fs::write(dir.join("audit-head.txt"), "+0 genesis\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("audit-head.txt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(PersistedState::load(&dir).is_err());
    }
}

#[cfg(test)]
mod proof163_tests {
    use super::*;

    #[test]
    fn proof163_sshd_multi_token_and_unicode_ws_not_protected() {
        let hard = "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n";
        assert_eq!(
            check_from_sshd_config(Some(hard), "t").status,
            Status::Protected
        );
        for extra in [
            // Second AuthorizedKeysFile path is another key list
            // this check never vouched for; first-token-only
            // judging must not call it standard.
            "AuthorizedKeysFile .ssh/authorized_keys /tmp/evil_keys\n",
            "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys\n",
            "AuthorizedKeysFile .ssh/authorized_keys\nAuthorizedKeysFile .ssh/authorized_keys2\n",
            // Extra token after a judged value: sshd rejects or
            // reads differently; not verified key-only.
            "PermitUserEnvironment no extra\n",
            "AuthorizedKeysCommand /bin/true extra\n",
            // Unicode whitespace is not sshd grammar; a NBSP-
            // indented directive must not be trim-repaired into
            // the judged config.
            "\u{a0}PermitUserEnvironment yes\n",
            "PermitUserEnvironment\u{a0}yes\n",
        ] {
            let text = format!("{hard}{extra}");
            assert_ne!(
                check_from_sshd_config(Some(&text), "t").status,
                Status::Protected,
                "{extra:?}"
            );
        }
        // The standard pair together remains standard.
        let pair = format!("{hard}AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n");
        assert_eq!(
            check_from_sshd_config(Some(&pair), "t").status,
            Status::Protected
        );
        // Sudoers: Unicode whitespace around an include makes
        // the evidence malformed, not verified absence.
        for text in [
            "#include\u{a0}/etc/sudoers.d/extra\nroot ALL=(ALL) ALL\n",
            "root ALL=(ALL) ALL\n\u{2003}alice ALL=(ALL) ALL\n",
        ] {
            assert_ne!(
                check_from_sudoers(text, "t").status,
                Status::Protected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn proof163_privacy_file_exact_writer_grammar() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-security-proof163-privacy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let good = PersistedState::default().privacy.serialize();
        let write_private = |text: &str| {
            std::fs::write(dir.join("privacy.txt"), text).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    dir.join("privacy.txt"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        };
        write_private(&good);
        assert!(
            PersistedState::load(&dir).is_ok(),
            "{:?}",
            PersistedState::load(&dir).err()
        );
        let mut lines: Vec<&str> = good.lines().collect();
        lines.swap(1, 2);
        let reordered = format!("{}\n", lines.join("\n"));
        for bad in [
            good.replace('\n', "\r\n"),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("# extra\n{good}"),
            good.replacen("crash-reports=0", "crash-reports = 0", 1),
            good.replacen("crash-reports=0\n", "", 1),
            reordered,
            "agent-api=1\n".to_string(),
        ] {
            write_private(&bad);
            assert!(PersistedState::load(&dir).is_err(), "{bad:?}");
            assert_eq!(
                std::fs::read_to_string(dir.join("privacy.txt")).unwrap(),
                bad
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
