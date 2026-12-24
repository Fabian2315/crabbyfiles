//! Semantic agent API: a UI-free facade over an opened archive
//! for agents and automation, following the suite pattern
//! (crabby-paint / crabby-clipboard): explicit permissions,
//! confirmation for destructive control actions, and an audit
//! entry for every control attempt and content read.
//!
//! Safety shape (extraction is the destructive surface here):
//! - Default is read-only listing/integrity. Entry *contents*
//!   need the separate `can_read_content` grant, are size-capped,
//!   and every read is audited.
//! - Extract/create destinations *and create sources* must lie
//!   inside a host-granted root (`allowed_root`), judged after
//!   resolving symlinks in existing ancestors; with no root
//!   granted both are refused outright, so an agent cannot pick
//!   arbitrary paths or archive files from outside the grant
//!   into it. Credential-named components (`.env`, `.ssh/…`)
//!   are refused in destinations, entry names, and source trees:
//!   archiving must not launder a secret under a benign name,
//!   extracting must not plant one (e.g. `.ssh/authorized_keys`),
//!   and reading one out of an archive is refused the same way
//!   (a plain content grant must not expose credential entries).
//! - `Overwrite::Replace` additionally needs the separate
//!   `can_overwrite` grant. The default extract mode is `Skip`.
//! - Underneath, `ArchiveDoc::extract` preflights everything
//!   (path-slip, links, duplicates, planted symlinks, bomb
//!   budget) and writes through core's contained extraction;
//!   `DropQueue::create_file` refuses to overwrite anything.
//!
//! Library facade only, not a network service / MCP endpoint;
//! see README. A future MCP transport must authenticate the
//! caller and map tools onto these methods, not bypass them.

use std::path::{Component, Path, PathBuf};

use crate::probe::ArchiveProbe;
use crate::{
    ArchiveDoc, ConvertReport, CreateSpec, DropQueue, EditOp, EditReport, EntryPreview, EntryView,
    ExtractReport, IntegrityReport, Overwrite,
};

/// One edit operation through the agent facade. Add/replace
/// sources are paths confined to `allowed_root` exactly like
/// `create_archive` sources — in-memory bytes would let an
/// agent launder a secret it read elsewhere into the root
/// under a benign name, so they are not accepted here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentEditOp {
    Rename {
        index: usize,
        new_name: String,
    },
    Delete {
        index: usize,
    },
    /// Add a file or folder tree from inside `allowed_root`
    /// (expanded like the create queue; symlinks skipped).
    Add {
        path: PathBuf,
    },
    /// Replace one file entry's contents with a file from
    /// inside `allowed_root`.
    Replace {
        index: usize,
        path: PathBuf,
    },
}

/// Cap for `read_entry` through the agent facade.
pub const MAX_AGENT_ENTRY_BYTES: u64 = 1024 * 1024;
/// Cap for one `list`/`list_page` result. Truncation is reported
/// by `list_page` (`total_matched`/`truncated`), never silent.
pub const MAX_AGENT_LIST_ENTRIES: usize = 1000;
/// Audit ring bound: oldest entries drop past this, counted by
/// `audit_dropped`, so a long-lived facade cannot grow unbounded.
pub const MAX_AUDIT_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    /// Read entry contents into memory. Separate grant; audited.
    pub can_read_content: bool,
    pub can_control: bool,
    /// Allow `Overwrite::Replace` extraction. Separate grant:
    /// replacing existing files is the destructive case.
    pub can_overwrite: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_content: false,
            can_control: false,
            can_overwrite: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// One page of `list_page`: the capped entries plus honest
/// truncation accounting.
#[derive(Clone, Debug, PartialEq)]
pub struct ListPage {
    pub entries: Vec<EntryView>,
    pub total_matched: usize,
    pub truncated: bool,
}

pub struct AgentApi {
    // Private: public fields let any holder re-grant
    // itself permissions or call the model directly,
    // unaudited and unconfined, bypassing the facade.
    doc: ArchiveDoc,
    /// Host-granted root for extract/create destinations.
    allowed_root: Option<PathBuf>,
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Lexically absolutize (fold `.`/`..` without touching the
/// filesystem) for the allowed-root check. Symlink components
/// inside the destination are refused later by contained
/// extraction; a symlinked root itself is the host's choice.
fn absolute_lexical(p: &Path) -> PathBuf {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path that may not exist yet: canonicalize the
/// nearest existing ancestor (following symlinks) and append the
/// remaining components lexically. A destination under a
/// symlinked directory inside the root is judged by where it
/// will actually land, not by its lexical spelling.
fn resolve_lexical(p: &Path) -> PathBuf {
    let absolute = absolute_lexical(p);
    let mut ancestor: &Path = &absolute;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let canonical = loop {
        match std::fs::canonicalize(ancestor) {
            Ok(c) => break c,
            Err(_) => {
                let Some(name) = ancestor.file_name() else {
                    break absolute.clone();
                };
                rest.push(name.to_os_string());
                let Some(parent) = ancestor.parent() else {
                    break absolute.clone();
                };
                ancestor = parent;
            }
        }
    };
    let mut resolved = canonical;
    for component in rest.iter().rev() {
        resolved.push(component);
    }
    resolved
}

/// One component judged as a credential name, with the
/// spellings other surfaces normalize away judged too:
/// Windows strips trailing dots/spaces per component, so
/// `.env ` and `.ssh ` are the credential names there,
/// and invisible-format characters do not launder them.
fn sensitive_name(name: &str) -> bool {
    // Trailing dot/space/Unicode-space noise does not
    // launder a credential name either: `.npmrc.bak ` and
    // `#.npmrc# ` are the same files on Windows and in
    // every trim-happy reader.
    let name = name.trim_end_matches(|c: char| {
        c == '.'
            || c == ' '
            || matches!(
                c,
                '\u{00a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
            )
    });
    // Backup/temp suffixes do not launder a credential
    // name: `.npmrc.bak` carries the same secrets.
    // Editor autosave wrapper (`#name#`) likewise.
    if name.len() > 2 && name.starts_with('#') && name.ends_with('#') {
        if sensitive_name(&name[1..name.len() - 1]) {
            return true;
        }
    }
    let lower_name = name.to_ascii_lowercase();
    for suffix in [
        ".bak",
        ".old",
        ".orig",
        ".save",
        ".swp",
        ".swo",
        ".swx",
        ".tmp",
        ".temp",
        ".backup",
        ".bkp",
        ".bk",
        ".rej",
        ".copy",
        ".dpkg-old",
        ".dpkg-new",
        ".rpmnew",
        ".rpmsave",
        ".pacnew",
        ".pacsave",
        ".ucf-old",
        // A compressed credential file carries the same
        // secrets one decode later.
        ".gz",
        ".zip",
        ".xz",
        ".bz2",
        ".zst",
        ".7z",
        ".rar",
        ".tgz",
        ".disabled",
        ".inactive",
        ".enc",
        ".txt",
        "~",
    ] {
        if lower_name.ends_with(suffix) && name.len() > suffix.len() {
            if sensitive_name(&name[..name.len() - suffix.len()]) {
                return true;
            }
        }
    }
    if lower_name.len() > 2
        && lower_name.as_bytes()[lower_name.len() - 2] == b'.'
        && lower_name.as_bytes()[lower_name.len() - 1].is_ascii_digit()
        && sensitive_name(&name[..name.len() - 2])
    {
        return true;
    }
    // Multi-digit rotation suffixes (`.12`, `.20261223`)
    // likewise.
    if let Some((head, digits)) = lower_name.rsplit_once('.') {
        if !head.is_empty()
            && digits.len() >= 2
            && digits.bytes().all(|b| b.is_ascii_digit())
            && sensitive_name(&name[..head.len()])
        {
            return true;
        }
    }
    // Unicode spaces (NBSP and friends) around a component
    // and fullwidth dots are the trailing-dot/space
    // disguise in another alphabet; normalize first.
    let unicode_space = |c: char| {
        matches!(
            c,
            '\u{00a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    };
    let mut normalized = String::with_capacity(name.len());
    let mut at_component_start = true;
    for c in name.chars() {
        if unicode_space(c) && at_component_start {
            continue;
        }
        at_component_start = c == '/';
        normalized.push(match c {
            '\u{ff0e}' | '\u{fe52}' | '\u{2024}' => '.',
            '\u{ff1a}' => ':',
            '\u{ff3f}' => '_',
            '\u{ff0d}' => '-',
            '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + 'A' as u32).unwrap_or(c),
            '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + 'a' as u32).unwrap_or(c),
            '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xff10 + '0' as u32).unwrap_or(c),
            _ => c,
        });
    }
    let name = normalized.trim_end_matches(unicode_space);
    let stripped: String = name
        .trim_end_matches(['.', ' '])
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    // An NTFS alternate-data-stream spelling
    // (`.env:evil`) names a stream of the credential
    // file itself; judge the stem too.
    let stem = stripped.split(':').next().unwrap_or(&stripped);
    // Destination-fold spellings are the same name on
    // case/normalization-insensitive filesystems: long-s
    // folds to s (`.ſsh` is `.ssh`), Kelvin to k.
    let folded = crate::analysis::destination_fold(&stripped);
    let folded_stem = crate::analysis::destination_fold(stem);
    // Drive-relative spelling (`C:.env`, `C:.ssh`): the
    // ADS stem split judged only `C`; judge the remainder
    // after the drive prefix too.
    let drive_remainder = {
        let bytes = stripped.as_bytes();
        if bytes.len() > 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            Some(&stripped[2..])
        } else {
            None
        }
    };
    // Credential stores the shared list does not name:
    // gcloud ADC, rclone/s3cmd/curl/wget/fetchmail/msmtp
    // configs (passwords in clear), HAR captures (auth
    // headers/cookies), KeePass 1.x databases, Azure CLI
    // token cache, gcloud credential directory.
    const EXTRA_SENSITIVE: &[&str] = &[
        "application_default_credentials.json",
        "rclone.conf",
        ".rclone.conf",
        ".s3cfg",
        ".curlrc",
        ".wgetrc",
        ".fetchmailrc",
        ".msmtprc",
        "accesstokens.json",
        "gcloud",
        ".authinfo",
        "local state",
        "secret.yaml",
        "secret.yml",
        "access_token.json",
        "api_key.txt",
        "cert9.db",
        "cookies.sqlite",
        "msal_token_cache.json",
        "clouds.yaml",
        "gradle.properties",
        ".yarnrc",
        "my.cnf",
        ".htdigest",
        "wg0.conf",
        "auth.json",
        "credentials.json",
        "my-credentials.json",
        "aws_credentials",
        "nuget.config",
        "local.properties",
        ".mylogin.cnf",
        "adbkey",
        ".envrc",
        "wpa_supplicant.conf",
        ".wpa_supplicant.conf",
        ".sops.yaml",
        "sops.yaml",
        ".sops.yml",
        "sops.yml",
        ".consul-token",
        ".nomad-token",
        "access-token",
        "refresh-token",
        "auth-token.txt",
        "api-token.txt",
        ".github_token",
        "github_token",
        ".gitlab-token",
        ".vault-token",
        ".terraformrc",
        "kubeconfig",
        ".dockerconfigjson",
        "dockerconfigjson",
        ".gnupg",
        "gnupg",
    ];
    let folded_lower = folded.to_ascii_lowercase();
    // Hyphen spellings of the underscore credential names,
    // and generic-suffix credential stores.
    let hyphen_folded = folded_lower.replace('-', "_");
    if EXTRA_SENSITIVE.contains(&folded_lower.as_str())
        || matches!(
            hyphen_folded.as_str(),
            "api_key.txt"
                | "access_token.json"
                | "auth_token.json"
                | "private_key"
                | "secret_key.txt"
        )
        || folded_lower.ends_with(".nmconnection")
        || folded_lower.ends_with(".age")
        || folded_lower.ends_with(".agekey")
        || folded_lower.ends_with(".kubeconfig")
        || folded_lower.ends_with(".tfstate")
        || folded_lower.ends_with(".har")
        || folded_lower.ends_with(".kdb")
        || folded_lower.ends_with(".keyring")
        || (folded_lower.starts_with("ssh_host_") && folded_lower.ends_with("_key"))
    {
        return true;
    }
    crabby_agent_types::is_sensitive_file_name(&stripped)
        || crabby_agent_types::is_sensitive_file_name(stem)
        || crabby_agent_types::is_sensitive_file_name(name)
        || crabby_agent_types::is_sensitive_file_name(&folded)
        || crabby_agent_types::is_sensitive_file_name(&folded_stem)
        || drive_remainder.is_some_and(|rest| {
            crabby_agent_types::is_sensitive_file_name(rest)
                || crabby_agent_types::is_sensitive_file_name(&crate::analysis::destination_fold(
                    rest,
                ))
        })
}

/// First credential-named component of `rel`, if any.
/// Entry shapes no read/preview verb may serve, however
/// readable the underlying bytes: refused kinds, split
/// fragments, encrypted files, unreadable methods. The
/// catalog already blocks these; the verbs must too.
fn verb_refused(doc: &ArchiveDoc, entry: &EntryView) -> bool {
    entry.is_refused_kind()
        || entry.split
        || (!entry.is_dir && entry.encryption != crate::Encryption::No)
        || (!entry.is_dir && !doc.entry_method_readable(entry))
}

fn sensitive_component(rel: &Path) -> Option<String> {
    // Fullwidth solidus/reverse-solidus are separator
    // spellings other toolchains normalize: judge the
    // components they spell, not the whole string.
    let text = rel.to_string_lossy();
    let normalized = text
        .replace(['\u{ff0f}', '\u{ff3c}'], "/")
        .replace('\\', "/");
    let components: Vec<&str> = normalized
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    // Credential files whose bare name is generic are
    // judged by their parent directory (gh hosts.yml,
    // docker config.json, wireguard *.conf). Pair judging
    // gets the same normalization as single names: backup
    // suffixes, trailing dots/spaces, fullwidth and fold
    // spellings, and a leading dot on the parent directory
    // (`.docker/`, `.git/`) do not launder the pair.
    fn pair_part(part: &str) -> String {
        // An ADS spelling (`hosts.yml:evil`) names a
        // stream of the credential file itself.
        let part = part.split(':').next().unwrap_or(part);
        let mut part = part.trim_end_matches(['.', ' ']).to_string();
        // Editor autosave wrapper (`#hosts.yml#`) likewise.
        if part.len() > 2 && part.starts_with('#') && part.ends_with('#') {
            part = part[1..part.len() - 1].to_string();
        }
        loop {
            let lower = part.to_ascii_lowercase();
            let mut stripped = false;
            for suffix in [
                ".bak", ".old", ".orig", ".save", ".swp", ".swo", ".swx", ".tmp", ".temp", ".copy",
                ".gz", ".zip", ".xz", ".bz2", ".zst", ".7z", ".rar", ".tgz", "~",
            ] {
                if lower.ends_with(suffix) && part.len() > suffix.len() {
                    part.truncate(part.len() - suffix.len());
                    part = part.trim_end_matches(['.', ' ']).to_string();
                    stripped = true;
                }
            }
            if !stripped {
                break;
            }
        }
        crate::analysis::destination_fold(&part)
    }
    for pair in components.windows(2) {
        let parent = pair_part(pair[0]);
        let parent = parent.strip_prefix('.').unwrap_or(&parent).to_string();
        let leaf = pair_part(pair[1]);
        if (parent == "gh" && leaf == "hosts.yml")
            || (parent == "docker" && leaf == "config.json")
            || (parent == "wireguard" && leaf.ends_with(".conf"))
            || (parent == "git" && leaf == "config")
            || (parent == "hg" && leaf == "hgrc")
            || (parent == "kube" && leaf == "config")
            || (parent == "aws" && leaf == "credentials")
            || (parent == "cargo" && matches!(leaf.as_str(), "credentials" | "credentials.toml"))
            || (parent == "composer" && leaf == "auth.json")
            || (parent == "gem" && leaf == "credentials")
            || (parent == "m2" && matches!(leaf.as_str(), "settings.xml" | "settings-security.xml"))
            || (matches!(parent.as_str(), "sbt" | "ivy2") && leaf == ".credentials")
            || (parent == "fly" && leaf == "config.yml")
            || (parent == "glab-cli" && leaf == "config.yml")
            || (parent == "gcloud" && leaf == "credentials.db")
            || (parent == "azure" && leaf == "azureprofile.json")
        {
            return Some(pair[1].to_string());
        }
    }
    components
        .into_iter()
        .find(|name| sensitive_name(name))
        .map(|name| name.to_string())
}

/// Bounded index list for audit detail: first 16, tail
/// counted (the log line itself is capped in `log`).
fn audit_indices(indices: &[usize]) -> String {
    let shown: Vec<String> = indices.iter().take(16).map(|i| i.to_string()).collect();
    if indices.len() > shown.len() {
        format!(
            "[{}; +{} more]",
            shown.join(","),
            indices.len() - shown.len()
        )
    } else {
        format!("[{}]", shown.join(","))
    }
}

/// Bounded operation summary for edit audit detail.
fn audit_ops(ops: &[AgentEditOp]) -> String {
    let shown: Vec<String> = ops
        .iter()
        .take(16)
        .map(|op| match op {
            AgentEditOp::Rename { index, new_name } => {
                format!("rename #{index} to {new_name:?}")
            }
            AgentEditOp::Delete { index } => format!("delete #{index}"),
            AgentEditOp::Add { path } => format!("add {}", path.display()),
            AgentEditOp::Replace { index, path } => {
                format!("replace #{index} from {}", path.display())
            }
        })
        .collect();
    if ops.len() > shown.len() {
        format!(
            "{}; +{} more op(s)",
            shown.join("; "),
            ops.len() - shown.len()
        )
    } else {
        shown.join("; ")
    }
}

impl AgentApi {
    pub fn new(
        doc: ArchiveDoc,
        allowed_root: Option<PathBuf>,
        permissions: AgentPermissions,
    ) -> Self {
        Self {
            doc,
            allowed_root,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// Host-granted permissions (read-only snapshot).
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Display name of the opened archive.
    pub fn display_name(&self) -> &str {
        &self.doc.display_name
    }

    /// Number of listed entries (names need `can_read`).
    pub fn entry_count(&self) -> usize {
        self.doc.entries.len()
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Audit detail carries archive-controlled entry names:
        // strip control characters (log-line injection) and cap
        // length, marking truncation instead of hiding it.
        let clean = crate::sanitize_metadata_line(&detail);
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail: clean,
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Audit entries dropped by the ring bound (0 normally).
    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    /// Capped listing. Compatibility wrapper: truncation at
    /// [`MAX_AGENT_LIST_ENTRIES`] is silent here, so new callers
    /// should use [`AgentApi::list_page`], which reports it.
    pub fn list(&self, query: &str) -> Result<Vec<EntryView>, String> {
        Ok(self.list_page(query)?.entries)
    }

    /// Listing with truncation reporting. Filters without
    /// cloning the whole matched set: only the returned page is
    /// cloned, however many entries match.
    pub fn list_page(&self, query: &str) -> Result<ListPage, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the archive".into());
        }
        if query.len() > 4096 {
            return Err("query too long (4096 byte cap)".into());
        }
        let prepared = crate::PreparedQuery::new(query);
        let mut entries = Vec::new();
        let mut total_matched = 0usize;
        for (pos, entry) in self.doc.entries.iter().enumerate() {
            if prepared.matches(entry) {
                total_matched += 1;
                if entries.len() < MAX_AGENT_LIST_ENTRIES {
                    // Re-stamp: index is doc position, never
                    // a forged/stale public field.
                    let mut entry = entry.clone();
                    entry.index = pos;
                    entries.push(entry);
                }
            }
        }
        Ok(ListPage {
            truncated: total_matched > entries.len(),
            entries,
            total_matched,
        })
    }

    /// Structural probe of the opened archive (ZIP64, split
    /// volumes, TAR variant, encryption counts). Read-only.
    pub fn probe(&self) -> Result<ArchiveProbe, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the archive".into());
        }
        Ok(self.doc.probe.clone())
    }

    /// Listing health (duplicates, collisions, unsafe names,
    /// largest entries). Read-only, no entry contents.
    pub fn health(&self) -> Result<crate::ListingHealth, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the archive".into());
        }
        Ok(crate::analyze_listing(&self.doc.entries))
    }

    /// Package/container metadata (DEB/RPM identity, scripts
    /// listed-never-executed, unverified signatures, CAB
    /// list-only entries). Read-only, no entry contents;
    /// empty for formats without package metadata.
    pub fn package_info(&self) -> Result<Vec<String>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the archive".into());
        }
        Ok(self.doc.package_lines())
    }

    pub fn test_integrity(&self) -> Result<IntegrityReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the archive".into());
        }
        Ok(self.doc.test_integrity())
    }

    /// Read one entry's contents (capped, audited).
    pub fn read_entry(&mut self, index: usize, now: i64) -> Result<Vec<u8>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "read_entry",
                "refused: can_read not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the archive".into());
        }
        if !self.permissions.can_read_content {
            self.log(
                now,
                "read_entry",
                "refused: can_read_content not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: entry contents need can_read_content".into());
        }
        let Some((name, size)) = self
            .doc
            .entries
            .get(index)
            .map(|e| (e.name.clone(), e.size))
        else {
            self.log(
                now,
                "read_entry",
                format!("no entry {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with index {index}"));
        };
        if size > MAX_AGENT_ENTRY_BYTES {
            self.log(
                now,
                "read_entry",
                format!("entry {index} is {size} bytes, over agent cap"),
                false,
                "no state changed",
            );
            return Err(format!(
                "entry is {size} bytes; agent read cap is {MAX_AGENT_ENTRY_BYTES}"
            ));
        }
        if self
            .doc
            .entries
            .get(index)
            .is_some_and(|e| verb_refused(&self.doc, e))
        {
            self.log(
                now,
                "read_entry",
                format!("entry {index} is link/special/split/encrypted/unreadable-method"),
                false,
                "no state changed",
            );
            return Err("entry is not readable (link/special/split/encrypted/method)".into());
        }
        // Credential-named entries are refused here exactly
        // as in extract/convert/edit: a content grant must
        // not become a secret-read verb for `.env`/`id_rsa`
        // entries inside an otherwise benign archive.
        if let Some(sensitive) = sensitive_component(&PathBuf::from(name.replace('\\', "/"))) {
            self.log(
                now,
                "read_entry",
                format!("refused: entry {name:?} contains sensitive name {sensitive:?}"),
                false,
                "no state changed",
            );
            return Err(format!(
                "entry {name:?} contains sensitive name {sensitive:?}; denied by default"
            ));
        }
        match self.doc.read_entry(index) {
            Ok(bytes) => {
                self.log(
                    now,
                    "read_entry",
                    format!("{name:?}, {} bytes", bytes.len()),
                    true,
                    "entry content was disclosed to the agent",
                );
                Ok(bytes)
            }
            Err(e) => {
                self.log(
                    now,
                    "read_entry",
                    format!("{name:?}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Bounded entry preview (text head / binary hex head).
    /// Discloses content, so it needs the same
    /// `can_read_content` grant as `read_entry` and is audited
    /// the same way; `max_bytes` is capped at the agent read cap.
    pub fn preview(
        &mut self,
        index: usize,
        max_bytes: usize,
        now: i64,
    ) -> Result<EntryPreview, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "preview",
                "refused: can_read not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the archive".into());
        }
        if !self.permissions.can_read_content {
            self.log(
                now,
                "preview",
                "refused: can_read_content not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: entry contents need can_read_content".into());
        }
        // Preview decodes the whole entry in the model, so the
        // agent cap bounds the declared size too, not just the
        // returned head: a 50 MiB entry must not be inflated into
        // RAM to show a 1 KiB head through this facade.
        if let Some(size) = self.doc.entries.get(index).map(|e| e.size) {
            if size > MAX_AGENT_ENTRY_BYTES {
                self.log(
                    now,
                    "preview",
                    format!("entry {index} is {size} bytes, over agent cap"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "entry is {size} bytes; agent preview cap is {MAX_AGENT_ENTRY_BYTES}"
                ));
            }
        }
        if self
            .doc
            .entries
            .get(index)
            .is_some_and(|e| verb_refused(&self.doc, e))
        {
            self.log(
                now,
                "preview",
                format!("entry {index} is link/special/split/encrypted/unreadable-method"),
                false,
                "no state changed",
            );
            return Err("entry is not previewable (link/special/split/encrypted/method)".into());
        }
        if let Some(entry_name) = self.doc.entries.get(index).map(|e| e.name.clone()) {
            if let Some(sensitive) =
                sensitive_component(&PathBuf::from(entry_name.replace('\\', "/")))
            {
                self.log(
                    now,
                    "preview",
                    format!("refused: entry {entry_name:?} contains sensitive name {sensitive:?}"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "entry {entry_name:?} contains sensitive name {sensitive:?}; denied by default"
                ));
            }
        }
        let capped = max_bytes.min(MAX_AGENT_ENTRY_BYTES as usize);
        match self.doc.preview_entry(index, capped) {
            Ok(preview) => {
                let name = self
                    .doc
                    .entries
                    .get(index)
                    .map(|e| e.name.clone())
                    .unwrap_or_default();
                self.log(
                    now,
                    "preview",
                    format!("{name:?}, up to {capped} bytes"),
                    true,
                    "entry content head was disclosed to the agent",
                );
                Ok(preview)
            }
            Err(e) => {
                self.log(
                    now,
                    "preview",
                    format!("entry {index}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        // A root that is not an existing directory can
        // hold no destinations; cataloguing control as
        // allowed there is false-ready.
        let root_is_directory = self
            .allowed_root
            .as_ref()
            .is_some_and(|root| std::fs::metadata(root).is_ok_and(|m| m.is_dir()));
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.allowed_root.is_none() {
            "permission denied: no allowed_root granted by host".to_string()
        } else if !root_is_directory {
            "permission denied: allowed_root is not an existing directory".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation, inside allowed_root".to_string()
        } else {
            "allowed inside allowed_root".to_string()
        };
        let control_allowed = self.permissions.can_control && root_is_directory;
        // Extract/convert/edit disclose contents: they also
        // need can_read, in catalog and verb alike.
        let read_control_allowed = control_allowed && self.permissions.can_read;
        let read_control_reason = if !self.permissions.can_read {
            "permission denied: agent may not read".to_string()
        } else {
            control_reason.clone()
        };
        // Encrypted empty directories carry no data and do
        // not block convert/edit (model rule). Sensitive
        // entry names block convert/edit/extract verbs, so
        // the catalog must not call them allowed either.
        let sensitive = self
            .doc
            .entries
            .iter()
            .any(|e| sensitive_component(&PathBuf::from(e.name.replace('\\', "/"))).is_some());
        let encrypted_blocked = self.doc.entries.iter().any(|e| {
            !e.is_dir
                && (e.encryption.is_encrypted()
                    || matches!(e.encryption, crate::Encryption::Unknown(_)))
        });
        // Link/special entries refuse whole-archive
        // extract/convert verbs; the catalog must not call
        // them allowed either (edit may delete them, so it
        // is not blocked on this alone).
        let refused_kind = self.doc.entries.iter().any(|e| e.is_refused_kind());
        // Unsafe/Windows-hostile/colliding names refuse
        // whole-archive extract/convert verbs; the catalog
        // must not call them allowed either.
        // Name/shape blocking judges the same health the
        // verbs' plans judge: unsafe/Windows-hostile names,
        // duplicate or fold-colliding destinations, and a
        // file that is another entry's parent. Payload-root
        // and duplicate payload-free directories are benign
        // shapes the plans dedupe, not blocks.
        let health = crate::analysis::analyze_listing(&self.doc.entries);
        let name_blocked = !health.unsafe_names.is_empty()
            || !health.windows_hostile.is_empty()
            || !health.duplicate_names.is_empty()
            || !health.case_collisions.is_empty()
            || !health.file_is_parent.is_empty();
        // Aggregate budget: a listing whose declared
        // totals/ratios the extraction and create budgets
        // refuse outright is not convert/extract ready,
        // however clean each name reads.
        let limits = crate::extraction_limits();
        let total_unpacked: Option<u64> = self
            .doc
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .try_fold(0u64, |sum, e| sum.checked_add(e.size));
        let budget_blocked = total_unpacked.is_none()
            || total_unpacked.is_some_and(|total| {
                total > limits.max_total_bytes || total > crate::MAX_CREATE_BYTES
            })
            || self.doc.entries.len() > limits.max_entries
            || self
                .doc
                .entries
                .iter()
                .any(|e| crate::ratio_budget_refuses(e.size, e.packed_size));
        let split_fragment = self
            .doc
            .entries
            .iter()
            .any(|e| e.split && self.doc.volume_count <= 1);
        let split_probe = self.doc.probe.needs_other_volumes();
        let convert_blocked = encrypted_blocked
            || sensitive
            || name_blocked
            || budget_blocked
            || split_fragment
            || refused_kind
            || split_probe
            || self.doc.entries.is_empty()
            || self
                .doc
                .entries
                .iter()
                .any(|e| !self.doc.entry_method_readable(e) || e.dir_carries_payload());
        let edit_blocked = encrypted_blocked || sensitive || split_probe;
        // Agent extract holds no password: encrypted/
        // unknown-encryption entries block it exactly as
        // they block convert/edit.
        let extract_blocked = sensitive
            || name_blocked
            || budget_blocked
            || refused_kind
            || encrypted_blocked
            || self
                .doc
                .entries
                .iter()
                .any(|e| !self.doc.entry_method_readable(e) || e.dir_carries_payload())
            || split_fragment
            || split_probe
            || self.doc.entries.is_empty();
        // Read/preview catalog honesty: allowed only when
        // some entry can actually be read/previewed under
        // the facade rules (kind, size cap, encryption,
        // sensitivity, split fragment).
        let entry_readable = |e: &crate::EntryView| {
            !e.is_dir
                && !e.is_refused_kind()
                && self.doc.entry_method_readable(e)
                && e.size <= MAX_AGENT_ENTRY_BYTES
                && e.encryption == crate::Encryption::No
                && !e.split
                && sensitive_component(&PathBuf::from(e.name.replace('\\', "/"))).is_none()
        };
        let any_readable = self.doc.entries.iter().any(entry_readable);
        let any_previewable = self.doc.entries.iter().any(|e| {
            entry_readable(e)
                || (e.is_dir
                    && !e.split
                    && !e.is_refused_kind()
                    && !e.dir_carries_payload()
                    && sensitive_component(&PathBuf::from(e.name.replace('\\', "/"))).is_none())
        });
        let mk = |name, description, allowed, confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation: confirmation,
            reason,
        };
        vec![
            mk(
                "list",
                "List entries",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "probe",
                "Structural probe (ZIP64/split/TAR variant/encryption)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "health",
                "Listing health (duplicates/collisions/unsafe names)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "package_info",
                "Package metadata (DEB/RPM/CAB identity, scripts, signature honesty)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "test_integrity",
                "Decode-check every entry",
                self.permissions.can_read,
                false,
                read_reason,
            ),
            mk(
                "read_entry",
                "Read entry contents (capped, audited)",
                self.permissions.can_read && self.permissions.can_read_content && any_readable,
                false,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".into()
                } else if !self.permissions.can_read_content {
                    "permission denied: needs can_read_content".into()
                } else if !any_readable {
                    "permission denied: no entry is readable under the agent rules".into()
                } else {
                    "allowed, audited".into()
                },
            ),
            mk(
                "preview",
                "Preview entry contents (bounded head, audited)",
                self.permissions.can_read
                    && self.permissions.can_read_content
                    && any_previewable,
                false,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".into()
                } else if !self.permissions.can_read_content {
                    "permission denied: needs can_read_content".into()
                } else if !any_previewable {
                    "permission denied: no entry is previewable under the agent rules".into()
                } else {
                    "allowed, audited".into()
                },
            ),
            mk(
                "extract",
                "Extract entries under allowed_root (Skip/Fail)",
                read_control_allowed && !extract_blocked,
                self.permissions.require_confirmation,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".to_string()
                } else if extract_blocked {
                    "permission denied: sensitive, encrypted/unknown-encryption, link/special, split, or empty archive refuse agent extract"
                        .to_string()
                } else {
                    read_control_reason.clone()
                },
            ),
            mk(
                "extract_replace",
                "Extract replacing existing files",
                read_control_allowed && self.permissions.can_overwrite && !extract_blocked,
                self.permissions.require_confirmation,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".into()
                } else if !self.permissions.can_overwrite {
                    "permission denied: replacing needs can_overwrite".into()
                } else if extract_blocked {
                    "permission denied: sensitive, encrypted/unknown-encryption, link/special, split, or empty archive refuse agent extract"
                        .to_string()
                } else if !self.permissions.can_read {
                    "permission denied: agent may not read".to_string()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "create_archive",
                "Create a new archive file under allowed_root (never overwrites)",
                control_allowed,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "edit",
                "Rename/delete/add/replace entries into a new archive under allowed_root (never overwrites; encrypted entries refuse)",
                read_control_allowed && !edit_blocked,
                self.permissions.require_confirmation,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".to_string()
                } else if edit_blocked {
                    "permission denied: encrypted/unknown-encryption or sensitive entries refuse agent edit (never strips encryption)"
                        .to_string()
                } else {
                    read_control_reason.clone()
                },
            ),
            mk(
                "convert",
                "Convert entries to a new archive under allowed_root (never overwrites; output is not encrypted)",
                // The facade refuses encrypted entries outright
                // (it holds no password and must not strip
                // protection), so the catalog must not call
                // convert allowed on an encrypted archive.
                read_control_allowed && !convert_blocked,
                self.permissions.require_confirmation,
                if !self.permissions.can_read {
                    "permission denied: agent may not read".to_string()
                } else if convert_blocked {
                    "permission denied: encrypted/unknown-encryption, sensitive, or link/special entries refuse agent convert (never strips encryption)"
                        .to_string()
                } else {
                    read_control_reason
                },
            ),
        ]
    }

    fn gate_dest(
        &mut self,
        action: &str,
        dest: &Path,
        confirmed: bool,
        now: i64,
    ) -> Result<PathBuf, String> {
        self.gate_dest_read(action, dest, confirmed, now, false)
    }

    fn gate_dest_read(
        &mut self,
        action: &str,
        dest: &Path,
        confirmed: bool,
        now: i64,
        needs_read: bool,
    ) -> Result<PathBuf, String> {
        // Extract/convert/edit disclose full entry contents
        // into the root: can_control alone (write-only
        // automation) must not read the archive out.
        if needs_read && !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: can_read not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the archive".into());
        }
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let Some(root) = &self.allowed_root else {
            self.log(
                now,
                action,
                "refused: no allowed_root granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: no allowed_root granted by host".into());
        };
        let root_abs = resolve_lexical(root);
        let dest_abs = resolve_lexical(dest);
        if !dest_abs.starts_with(&root_abs) {
            self.log(
                now,
                action,
                format!(
                    "refused: {} is outside allowed_root {}",
                    dest.display(),
                    root.display()
                ),
                false,
                "no state changed",
            );
            return Err(format!(
                "destination {} is outside the granted root",
                dest.display()
            ));
        }
        // Writing into a credential-named subtree plants secrets
        // (extract to `.ssh/` + `authorized_keys`); refuse it
        // like reading one.
        if let Ok(rel) = dest_abs.strip_prefix(&root_abs) {
            if let Some(name) = sensitive_component(rel) {
                self.log(
                    now,
                    action,
                    format!("refused: destination contains sensitive name {name:?}"),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "destination contains sensitive name {name:?}; denied by default"
                ));
            }
        }
        Ok(dest_abs)
    }

    /// Confine one create_archive source: it must exist, resolve
    /// (through symlinks) inside the granted root, and its tree
    /// must contain no credential-named descendant. Without this,
    /// `create_archive` was a tree-copy verb with no source
    /// confinement at all: archive `~/.env` (or a folder holding
    /// `notes.txt -> ../.env`, or `.ssh/`) into the root under a
    /// benign archive name and read it back. Symlink descendants
    /// are skipped by `DropQueue::expand`, never followed, so
    /// the walk does not descend them either; a top-level source
    /// symlink is judged by its canonical target.
    fn gate_source(
        &mut self,
        action: &str,
        root_abs: &Path,
        src: &Path,
        now: i64,
    ) -> Result<(PathBuf, u64, usize), String> {
        let refuse = |api: &mut Self, reason: String| -> String {
            api.log(
                now,
                action,
                format!("refused: {reason}"),
                false,
                "no state changed",
            );
            reason
        };
        let canonical = match std::fs::canonicalize(src) {
            Ok(c) => c,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("source {} cannot be resolved: {e}", src.display()),
                ))
            }
        };
        if !canonical.starts_with(root_abs) {
            return Err(refuse(
                self,
                format!("source {} is outside the granted root", src.display()),
            ));
        }
        if let Ok(rel) = canonical.strip_prefix(root_abs) {
            if let Some(name) = sensitive_component(rel) {
                return Err(refuse(
                    self,
                    format!("source contains sensitive name {name:?}; denied by default"),
                ));
            }
        }
        // Walk the tree (not following symlinks) for
        // credential-named descendants, capped so a huge tree
        // is refused rather than walked forever.
        const MAX_SOURCE_ENTRIES: usize = 100_000;
        let mut seen = 0usize;
        let mut total_bytes: u64 = 0;
        let mut stack = vec![canonical.clone()];
        while let Some(path) = stack.pop() {
            seen += 1;
            if seen > MAX_SOURCE_ENTRIES {
                return Err(refuse(
                    self,
                    format!("source tree exceeds {MAX_SOURCE_ENTRIES} entries"),
                ));
            }
            if path != canonical {
                if let Some(name) = path.file_name().map(|n| n.to_string_lossy()) {
                    if sensitive_name(&name) {
                        return Err(refuse(
                            self,
                            format!(
                                "sensitive file name {name:?} inside {} is denied by default",
                                src.display()
                            ),
                        ));
                    }
                }
                // Parent-judged pairs inside the tree
                // (`tree/gh/hosts.yml`): the basename alone
                // is benign, so judge the descendant's path
                // relative to the granted root and to the
                // source's parent (the archive entry shape).
                for base in [Some(root_abs), canonical.parent()] {
                    if let Some(rel) = base.and_then(|b| path.strip_prefix(b).ok()) {
                        if let Some(name) = sensitive_component(rel) {
                            return Err(refuse(
                                self,
                                format!(
                                    "sensitive file name {name:?} inside {} is denied by default",
                                    src.display()
                                ),
                            ));
                        }
                    }
                }
            }
            // A hardlink inside the root to a file outside it
            // canonicalizes inside the root; its content is
            // nevertheless outside the grant. Multiply-linked
            // regular files are refused as sources.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if let Ok(meta) = std::fs::symlink_metadata(&path) {
                    if meta.is_file() && meta.nlink() > 1 {
                        return Err(refuse(
                            self,
                            format!(
                                "source {} is hardlinked ({} links); content may live outside the granted root",
                                path.display(),
                                meta.nlink()
                            ),
                        ));
                    }
                }
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if meta.is_file() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                }
            }
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => match std::fs::read_dir(&path) {
                    Ok(items) => {
                        for item in items {
                            // Bound the stack itself: one huge
                            // directory must hit the entry cap
                            // before it is materialized.
                            if seen + stack.len() > MAX_SOURCE_ENTRIES {
                                return Err(refuse(
                                    self,
                                    format!("source tree exceeds {MAX_SOURCE_ENTRIES} entries"),
                                ));
                            }
                            match item {
                                Ok(item) => stack.push(item.path()),
                                Err(e) => {
                                    return Err(refuse(
                                        self,
                                        format!("cannot list {}: {e}", path.display()),
                                    ))
                                }
                            }
                        }
                    }
                    Err(e) => {
                        return Err(refuse(self, format!("cannot list {}: {e}", path.display())))
                    }
                },
                Ok(_) => {}
                Err(e) => return Err(refuse(self, format!("cannot stat {}: {e}", path.display()))),
            }
        }
        Ok((canonical, total_bytes, seen))
    }

    /// Extract `indices` (or all when `None`) under `dest`,
    /// which must be inside the granted root. `Replace` needs
    /// `can_overwrite` on top of control + confirmation.
    pub fn extract(
        &mut self,
        indices: Option<&[usize]>,
        dest: &Path,
        overwrite: Overwrite,
        confirmed: bool,
        now: i64,
    ) -> Result<ExtractReport, String> {
        let action = if overwrite == Overwrite::Replace {
            "extract_replace"
        } else {
            "extract"
        };
        let dest = self.gate_dest_read(action, dest, confirmed, now, true)?;
        if overwrite == Overwrite::Replace && !self.permissions.can_overwrite {
            self.log(
                now,
                action,
                "refused: can_overwrite not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: replacing files needs can_overwrite".into());
        }
        if indices.is_some_and(|idxs| idxs.len() > crate::MAX_LISTED_ENTRIES) {
            self.log(
                now,
                action,
                "refused: too many indices".into(),
                false,
                "no state changed",
            );
            return Err("too many entry indices".into());
        }
        if indices.is_some_and(|idxs| idxs.is_empty()) {
            self.log(
                now,
                action,
                "refused: empty selection".into(),
                false,
                "no state changed",
            );
            return Err("empty extract selection".into());
        }
        // Entry names are agent/archive-controlled: extracting
        // `.ssh/authorized_keys` or `.env` under a benign dest
        // plants a credential the dest check cannot see.
        let selected: Vec<usize> = match indices {
            Some(idxs) => idxs.to_vec(),
            None => (0..self.doc.entries.len()).collect(),
        };
        if selected.is_empty() {
            self.log(
                now,
                action,
                "refused: empty selection".into(),
                false,
                "no state changed",
            );
            return Err("empty extract selection".into());
        }
        // The joined destination is judged too: extracting
        // a benign `hosts.yml` into a `gh/` dest plants the
        // credential pair neither half triggers alone.
        let dest_rel = self
            .allowed_root
            .as_deref()
            .map(|root| resolve_lexical(root))
            .and_then(|root| dest.strip_prefix(&root).ok().map(|r| r.to_path_buf()))
            .unwrap_or_default();
        for idx in &selected {
            if let Some(entry_name) = self.doc.entries.get(*idx).map(|e| e.name.clone()) {
                let rel = PathBuf::from(entry_name.replace('\\', "/"));
                let joined = dest_rel.join(&rel);
                if let Some(name) =
                    sensitive_component(&rel).or_else(|| sensitive_component(&joined))
                {
                    self.log(
                        now,
                        action,
                        format!(
                            "refused: entry {:?} contains sensitive name {name:?}",
                            entry_name
                        ),
                        false,
                        "no state changed",
                    );
                    return Err(format!(
                        "entry {:?} contains sensitive name {name:?}; denied by default",
                        entry_name
                    ));
                }
            }
        }
        let result = match indices {
            Some(idxs) => self.doc.extract(idxs, &dest, overwrite),
            None => self.doc.extract_all(&dest, overwrite),
        };
        match result {
            Ok(report) => {
                self.log(
                    now,
                    action,
                    format!(
                        "{} files ({} bytes) to {}, {} skipped, {} modification times restored{}; indices {}, confirmed={confirmed}",
                        report.written.len(),
                        report.bytes_written,
                        dest.display(),
                        report.skipped.len(),
                        report.mtimes_restored,
                        report
                            .mtime_warning_summary()
                            .map(|w| format!("; {w}"))
                            .unwrap_or_default(),
                        audit_indices(&selected)
                    ),
                    true,
                    "delete the extracted files to undo; replaced files cannot be restored",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(now, action, format!("{}: {e}", dest.display()), false, "extraction preflight writes nothing on refusal; a mid-write I/O error may leave earlier files");
                Err(e.to_string())
            }
        }
    }

    /// Queue `paths` and create a new archive at `out` (inside
    /// the granted root). Never overwrites an existing file.
    pub fn create_archive(
        &mut self,
        paths: &[PathBuf],
        out: &Path,
        spec: CreateSpec,
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        let out = self.gate_dest("create_archive", out, confirmed, now)?;
        if paths.is_empty() || paths.len() > 1000 {
            self.log(
                now,
                "create_archive",
                format!("bad path count {}", paths.len()),
                false,
                "no state changed",
            );
            return Err("create_archive needs 1..=1000 paths".into());
        }
        // Sources are confined like destinations (see
        // gate_source): no archiving outside the grant, no
        // credential-named descendants laundered into the root.
        let root_abs = resolve_lexical(
            self.allowed_root
                .as_deref()
                .expect("gate_dest required a root"),
        );
        let mut confined = Vec::with_capacity(paths.len());
        // Cumulative across sources, like agent edit: the
        // per-source walk cap alone let 1000 trees each
        // walk 100k entries before expand judged the total.
        let mut cumulative_bytes: u64 = 0;
        let mut cumulative_items: usize = 0;
        for src in paths {
            let (path, src_bytes, src_items) =
                self.gate_source("create_archive", &root_abs, src, now)?;
            cumulative_bytes = cumulative_bytes.saturating_add(src_bytes);
            cumulative_items = cumulative_items.saturating_add(src_items);
            if cumulative_bytes > crate::MAX_CREATE_BYTES
                || cumulative_items > crate::MAX_CREATE_ITEMS
            {
                let reason = format!(
                    "cumulative create sources exceed the create cap ({} bytes, {} items)",
                    cumulative_bytes, cumulative_items
                );
                self.log(
                    now,
                    "create_archive",
                    format!("refused: {reason}"),
                    false,
                    "no state changed",
                );
                return Err(reason);
            }
            confined.push(path);
        }
        // Ancestor + descendant sources duplicate the
        // subtree under two names silently; all-or-nothing
        // means refusing the overlap by name.
        for (i, a) in confined.iter().enumerate() {
            for b in &confined[i + 1..] {
                if a.starts_with(b) || b.starts_with(a) {
                    let reason = format!(
                        "overlapping source paths {} and {} (one is an ancestor of the other)",
                        a.display(),
                        b.display()
                    );
                    self.log(
                        now,
                        "create_archive",
                        format!("refused: {reason}"),
                        false,
                        "no state changed",
                    );
                    return Err(reason);
                }
            }
        }
        // No silent drops through this facade: a duplicate
        // source, a duplicate-basename source the queue marks
        // Duplicate, or a symlink/special descendant expansion
        // would skip must refuse the whole create, not report
        // success for a partial archive. (The GUI shows queue
        // states and warnings; an agent caller sees only the
        // result, so the result must be all-or-nothing.)
        {
            let mut unique = std::collections::HashSet::new();
            if confined.iter().any(|path| !unique.insert(path.clone())) {
                self.log(
                    now,
                    "create_archive",
                    "refused: duplicate source path".into(),
                    false,
                    "no state changed",
                );
                return Err("duplicate source path".into());
            }
        }
        let mut queue = DropQueue::new();
        queue.add_paths(&confined);
        if let Some(item) = queue
            .items
            .iter()
            .find(|item| item.state != crate::QueueState::Ready)
        {
            let reason = format!(
                "source {} is not archivable as-is ({:?}); refusing to drop it silently",
                item.path.display(),
                item.state
            );
            self.log(
                now,
                "create_archive",
                format!("refused: {reason}"),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let expanded = queue.expand().map_err(|e| e.to_string());
        let (items, warnings) = match expanded {
            Ok(pair) => pair,
            Err(e) => {
                self.log(
                    now,
                    "create_archive",
                    format!("{}: {e}", out.display()),
                    false,
                    "no file written (existing files are never overwritten)",
                );
                return Err(e);
            }
        };
        if !warnings.is_empty() {
            let reason = format!(
                "expansion would skip entries ({}); refusing to drop them silently",
                warnings.join("; ")
            );
            self.log(
                now,
                "create_archive",
                format!("refused: {reason}"),
                false,
                "no state changed",
            );
            return Err(reason);
        }
        let write_result = (|| -> Result<u64, String> {
            let bytes = crate::create_archive(spec, &items).map_err(|e| e.to_string())?;
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .map_err(|e| e.to_string())?;
            if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(&out);
                return Err(e.to_string());
            }
            Ok(bytes.len() as u64)
        })();
        match write_result.map(|bytes| (bytes, warnings)) {
            Ok((bytes, warnings)) => {
                self.log(
                    now,
                    "create_archive",
                    format!(
                        "wrote {} ({bytes} bytes, {} warnings) as {} from {} source(s) [{}], confirmed={confirmed}",
                        out.display(),
                        warnings.len(),
                        spec.format.label(),
                        confined.len(),
                        confined
                            .iter()
                            .take(16)
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    true,
                    "delete the created archive to undo",
                );
                Ok(bytes)
            }
            Err(e) => {
                self.log(
                    now,
                    "create_archive",
                    format!("{}: {e}", out.display()),
                    false,
                    "no file written (existing files are never overwritten)",
                );
                Err(e.to_string())
            }
        }
    }

    /// Convert `indices` (or all when `None`) of the opened
    /// archive into a new archive at `out` (inside the granted
    /// root, never overwriting). Encrypted entries refuse:
    /// the facade holds no password, and converting would strip
    /// protection — that decision stays with the human in the
    /// GUI, which prompts and warns. Credential-named entries
    /// refuse like extract, so conversion cannot launder a
    /// secret entry into a fresh archive under the root.
    pub fn convert(
        &mut self,
        indices: Option<&[usize]>,
        out: &Path,
        spec: CreateSpec,
        confirmed: bool,
        now: i64,
    ) -> Result<ConvertReport, String> {
        let out = self.gate_dest_read("convert", out, confirmed, now, true)?;
        if indices.is_some_and(|idxs| idxs.len() > crate::MAX_LISTED_ENTRIES) {
            self.log(
                now,
                "convert",
                "refused: too many indices".into(),
                false,
                "no state changed",
            );
            return Err("too many entry indices".into());
        }
        let selected: Vec<usize> = match indices {
            Some(idxs) => idxs.to_vec(),
            None => (0..self.doc.entries.len()).collect(),
        };
        if selected.is_empty() {
            self.log(
                now,
                "convert",
                "refused: empty selection".into(),
                false,
                "no state changed",
            );
            return Err("empty convert selection".into());
        }
        for idx in &selected {
            if let Some((entry_name, encrypted, unknown)) = self.doc.entries.get(*idx).map(|e| {
                (
                    e.name.clone(),
                    e.encryption.is_encrypted() && !e.is_dir,
                    matches!(e.encryption, crate::Encryption::Unknown(_)) && !e.is_dir,
                )
            }) {
                if unknown {
                    self.log(
                        now,
                        "convert",
                        format!("refused: entry {entry_name:?} encryption state unknown"),
                        false,
                        "no state changed",
                    );
                    return Err(format!(
                        "entry {entry_name:?} encryption state unknown; refusing to convert as plain"
                    ));
                }
                let rel = PathBuf::from(entry_name.replace('\\', "/"));
                if let Some(name) = sensitive_component(&rel) {
                    self.log(
                        now,
                        "convert",
                        format!(
                            "refused: entry {:?} contains sensitive name {name:?}",
                            entry_name
                        ),
                        false,
                        "no state changed",
                    );
                    return Err(format!(
                        "entry {:?} contains sensitive name {name:?}; denied by default",
                        entry_name
                    ));
                }
                if encrypted {
                    self.log(
                        now,
                        "convert",
                        format!(
                            "refused: entry {:?} is password-protected; agent convert never strips encryption",
                            entry_name
                        ),
                        false,
                        "no state changed",
                    );
                    return Err(format!(
                        "entry {:?} is password-protected; agent convert never strips encryption (use the GUI, which prompts and warns)",
                        entry_name
                    ));
                }
            }
        }
        match self.doc.convert_to_file(indices, spec, &out, None) {
            Ok(report) => {
                self.log(
                    now,
                    "convert",
                    format!(
                        "wrote {} ({} bytes, {} entries verified by reopening) as {}; indices {}, confirmed={confirmed}",
                        out.display(),
                        report.bytes_out,
                        report.verified_entries,
                        spec.format.label(),
                        audit_indices(&selected)
                    ),
                    true,
                    "delete the converted archive to undo",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "convert",
                    format!("{}: {e}", out.display()),
                    false,
                    "no file written (existing files are never overwritten)",
                );
                Err(e.to_string())
            }
        }
    }

    /// Edit the opened archive (rename/delete/add/replace)
    /// into a new archive at `out` (inside the granted root,
    /// never overwriting, source untouched). Encrypted kept
    /// entries refuse: the facade holds no password and
    /// editing would strip protection — that stays with the
    /// human in the GUI. Credential-named entries (kept,
    /// renamed-to, or added) refuse like convert/create, so
    /// an edit cannot launder a secret entry into a fresh
    /// archive under the root. Deleting an encrypted or
    /// credential-named entry is allowed: removal strips
    /// nothing and plants nothing.
    pub fn edit(
        &mut self,
        ops: &[AgentEditOp],
        out: &Path,
        spec: CreateSpec,
        confirmed: bool,
        now: i64,
    ) -> Result<EditReport, String> {
        let out = self.gate_dest_read("edit", out, confirmed, now, true)?;
        if ops.is_empty() || ops.len() > 1000 {
            self.log(
                now,
                "edit",
                format!("bad op count {}", ops.len()),
                false,
                "no state changed",
            );
            return Err("edit needs 1..=1000 operations".into());
        }
        let root_abs = resolve_lexical(
            self.allowed_root
                .as_deref()
                .expect("gate_dest required a root"),
        );
        // Entries the edit deletes (subtrees included) are
        // exempt from the kept-entry refusals below.
        let mut deleted: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for op in ops {
            if let AgentEditOp::Delete { index } = op {
                if let Some(entry) = self.doc.entries.get(*index) {
                    deleted.insert(*index);
                    if entry.is_dir {
                        // Same destination-fold subtree the
                        // model edit deletes (`./docs/` and
                        // `Docs/` both own `docs/a.txt`), so
                        // the kept-entry refusals judge the
                        // same set.
                        for (other_pos, other) in self.doc.entries.iter().enumerate() {
                            if crate::analysis::subtree_suffix(&entry.name, &other.name).is_some() {
                                deleted.insert(other_pos);
                            }
                        }
                    }
                }
            }
        }
        // Snapshot the kept-entry facts first: the refusal
        // path logs through &mut self.
        let kept: Vec<(usize, String, bool, bool)> = self
            .doc
            .entries
            .iter()
            .enumerate()
            .filter(|(pos, _)| !deleted.contains(pos))
            .map(|(pos, e)| {
                (
                    pos,
                    e.name.clone(),
                    e.encryption.is_encrypted() && !e.is_dir,
                    matches!(e.encryption, crate::Encryption::Unknown(_)) && !e.is_dir,
                )
            })
            .collect();
        for (entry_index, entry_name, entry_encrypted, entry_unknown) in &kept {
            let replaced_early = ops
                .iter()
                .any(|op| matches!(op, AgentEditOp::Replace { index, .. } if index == entry_index));
            if *entry_unknown && !replaced_early {
                self.log(
                    now,
                    "edit",
                    format!("refused: entry {:?} encryption state unknown", entry_name),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "entry {:?} encryption state unknown; refusing to edit as plain",
                    entry_name
                ));
            }
            let rel = PathBuf::from(entry_name.replace('\\', "/"));
            if let Some(name) = sensitive_component(&rel) {
                self.log(
                    now,
                    "edit",
                    format!(
                        "refused: entry {:?} contains sensitive name {name:?}",
                        entry_name
                    ),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "entry {:?} contains sensitive name {name:?}; denied by default",
                    entry_name
                ));
            }
            // A replaced entry's old bytes are never decoded,
            // so its encryption cannot be stripped by editing.
            let replaced = ops
                .iter()
                .any(|op| matches!(op, AgentEditOp::Replace { index, .. } if index == entry_index));
            if *entry_encrypted && !replaced {
                self.log(now, "edit", format!("refused: entry {:?} is password-protected; agent edit never strips encryption", entry_name), false, "no state changed");
                return Err(format!(
                    "entry {:?} is password-protected; agent edit never strips encryption (use the GUI, which prompts and warns)",
                    entry_name
                ));
            }
        }
        // Resolve ops into model ops, confining add/replace
        // sources and checking every resulting name.
        // Cumulative caps across ops: each expansion used
        // to get a fresh 512 MiB / 100k budget, so 1000 ops
        // could materialize far past the edit cap before
        // the plan judged the total.
        let mut cumulative_bytes: u64 = 0;
        let mut cumulative_items: usize = 0;
        let mut model_ops: Vec<EditOp> = Vec::new();
        for op in ops {
            match op {
                AgentEditOp::Rename { index, new_name } => {
                    if new_name.len() > 4096 {
                        let reason = format!(
                            "rename target is {} bytes, over the 4096-byte cap",
                            new_name.len()
                        );
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    let rel = PathBuf::from(new_name.replace('\\', "/"));
                    if let Some(name) = sensitive_component(&rel) {
                        self.log(
                            now,
                            "edit",
                            format!("refused: rename target contains sensitive name {name:?}"),
                            false,
                            "no state changed",
                        );
                        return Err(format!(
                            "rename target contains sensitive name {name:?}; denied by default"
                        ));
                    }
                    // Renaming a folder re-roots its subtree:
                    // `x/` (holding hosts.yml) renamed to
                    // `gh/` plants the credential pair.
                    if let Some(entry) = self.doc.entries.get(*index) {
                        if entry.is_dir {
                            // Only a direct child leaf can
                            // complete a parent-judged pair
                            // with the new folder name; deeper
                            // pairs already exist in the kept
                            // names judged above. Judging every
                            // resulting name was quadratic on a
                            // subtree flood.
                            for other in &self.doc.entries {
                                if let Some(suffix) =
                                    crate::analysis::subtree_suffix(&entry.name, &other.name)
                                {
                                    if suffix.contains('/') {
                                        continue;
                                    }
                                    let resulting =
                                        format!("{}/{}", new_name.trim_end_matches('/'), suffix);
                                    let rel = PathBuf::from(resulting.replace('\\', "/"));
                                    if let Some(name) = sensitive_component(&rel) {
                                        self.log(now, "edit", format!("refused: rename would plant sensitive name {name:?}"), false, "no state changed");
                                        return Err(format!(
                                            "rename would plant sensitive name {name:?}; denied by default"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    model_ops.push(EditOp::Rename {
                        index: *index,
                        new_name: new_name.clone(),
                    });
                }
                AgentEditOp::Delete { index } => model_ops.push(EditOp::Delete { index: *index }),
                AgentEditOp::Add { path } => {
                    let (confined, src_bytes, src_items) =
                        self.gate_source("edit", &root_abs, path, now)?;
                    cumulative_bytes = cumulative_bytes.saturating_add(src_bytes);
                    cumulative_items = cumulative_items.saturating_add(src_items);
                    if cumulative_bytes > crate::MAX_CREATE_BYTES
                        || cumulative_items > crate::MAX_CREATE_ITEMS
                    {
                        let reason = format!(
                            "cumulative add/replace sources exceed the edit cap ({} bytes, {} items)",
                            cumulative_bytes, cumulative_items
                        );
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    let mut queue = DropQueue::new();
                    queue.add_paths(std::slice::from_ref(&confined));
                    let (items, warnings) = match queue.expand() {
                        Ok(pair) => pair,
                        Err(e) => {
                            let reason = e.to_string();
                            self.log(
                                now,
                                "edit",
                                format!("refused: {reason}"),
                                false,
                                "no state changed",
                            );
                            return Err(reason);
                        }
                    };
                    if !warnings.is_empty() {
                        // Same all-or-nothing rule as agent
                        // create: skipped symlink/special
                        // descendants refuse the edit.
                        let reason = format!(
                            "add source {} would skip entries ({}); refusing to drop them silently",
                            path.display(),
                            warnings.join("; ")
                        );
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    if items.is_empty() {
                        let reason = format!("nothing to add from {}", path.display());
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    for item in items {
                        model_ops.push(EditOp::Add(item));
                    }
                }
                AgentEditOp::Replace { index, path } => {
                    let (confined, src_bytes, src_items) =
                        self.gate_source("edit", &root_abs, path, now)?;
                    cumulative_bytes = cumulative_bytes.saturating_add(src_bytes);
                    cumulative_items = cumulative_items.saturating_add(src_items);
                    if cumulative_bytes > crate::MAX_CREATE_BYTES
                        || cumulative_items > crate::MAX_CREATE_ITEMS
                    {
                        let reason = format!(
                            "cumulative add/replace sources exceed the edit cap ({} bytes, {} items)",
                            cumulative_bytes, cumulative_items
                        );
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    let mut queue = DropQueue::new();
                    queue.add_paths(std::slice::from_ref(&confined));
                    let (items, warnings) = match queue.expand() {
                        Ok(pair) => pair,
                        Err(e) => {
                            let reason = e.to_string();
                            self.log(
                                now,
                                "edit",
                                format!("refused: {reason}"),
                                false,
                                "no state changed",
                            );
                            return Err(reason);
                        }
                    };
                    if !warnings.is_empty() {
                        let reason = format!(
                            "replace source {} would skip entries ({}); refusing to drop them silently",
                            path.display(),
                            warnings.join("; ")
                        );
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    // Exactly one file item: a folder holding
                    // one file plus subfolders would silently
                    // drop the subfolders through this
                    // all-or-nothing facade.
                    if items.len() != 1 || items[0].is_dir {
                        let reason =
                            format!("replace source {} must be exactly one file", path.display());
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    let files: Vec<_> = items.into_iter().filter(|i| !i.is_dir).collect();
                    if files.len() != 1 {
                        let reason =
                            format!("replace source {} must be exactly one file", path.display());
                        self.log(
                            now,
                            "edit",
                            format!("refused: {reason}"),
                            false,
                            "no state changed",
                        );
                        return Err(reason);
                    }
                    let item = files.into_iter().next().unwrap();
                    model_ops.push(EditOp::Replace {
                        index: *index,
                        data: item.data,
                        modified_unix: item.modified_unix,
                    });
                }
            }
        }
        match self.doc.edit_to_file(&model_ops, spec, &out, None) {
            Ok(report) => {
                self.log(
                    now,
                    "edit",
                    format!(
                        "wrote {} ({} bytes, {} entries verified by reopening; {} renamed, {} deleted, {} added, {} replaced) as {}; ops: {}; confirmed={confirmed}",
                        out.display(), report.bytes_out, report.verified_entries,
                        report.renamed, report.deleted, report.added, report.replaced,
                        spec.format.label(),
                        audit_ops(ops)
                    ),
                    true,
                    "delete the edited archive to undo; the source archive is untouched",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "edit",
                    format!("{}: {e}", out.display()),
                    false,
                    "no file written (existing files are never overwritten)",
                );
                Err(e.to_string())
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_archive;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-archive-agent-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_only_default() {
        let mut api = AgentApi::new(sample_archive(), None, AgentPermissions::default());
        assert!(!api.list("").unwrap().is_empty());
        assert!(api.test_integrity().is_ok());
        assert!(api.read_entry(0, 100).is_err());
        assert!(api.preview(0, 64, 100).is_err());
        assert!(api
            .extract(None, Path::new("/tmp/x"), Overwrite::Skip, true, 101)
            .is_err());
        assert_eq!(api.audit().len(), 3);
    }

    #[test]
    fn package_info_read_only_and_catalogued() {
        let api = AgentApi::new(
            crate::sample_deb_archive(),
            None,
            AgentPermissions::default(),
        );
        let lines = api.package_info().unwrap().join("\n");
        assert!(lines.contains("crabby-sample 0.2.0 (amd64)"), "{lines}");
        assert!(lines.contains("never executed"), "{lines}");
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "package_info" && a.allowed && !a.requires_confirmation));
        // No read grant: refused like every other read verb.
        let denied = AgentApi::new(
            crate::sample_deb_archive(),
            None,
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.package_info().is_err());
        assert!(denied
            .actions()
            .iter()
            .any(|a| a.name == "package_info" && !a.allowed));
    }

    #[test]
    fn extract_confined_and_replace_gated() {
        let root = tempdir("root");
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(sample_archive(), Some(root.clone()), perms);
        // Outside the granted root: refused even confirmed.
        assert!(api
            .extract(
                None,
                Path::new("/tmp/elsewhere"),
                Overwrite::Skip,
                true,
                200
            )
            .is_err());
        // Inside, but unconfirmed: refused.
        let dest = root.join("out");
        assert!(api
            .extract(None, &dest, Overwrite::Skip, false, 201)
            .is_err());
        let report = api
            .extract(None, &dest, Overwrite::Skip, true, 202)
            .unwrap();
        assert!(!report.written.is_empty());
        // Replace needs its own grant.
        assert!(api
            .extract(None, &dest, Overwrite::Replace, true, 203)
            .is_err());
        // Create never overwrites.
        let src = root.join("note.txt");
        std::fs::write(&src, b"hello").unwrap();
        // Agent create shares the queue expansion, so the source
        // mtime lands in the archive (set deterministically).
        std::fs::File::options()
            .write(true)
            .open(&src)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_709_251_199))
            .unwrap();
        let out = root.join("made.zip");
        api.create_archive(&[src.clone()], &out, CreateSpec::default(), true, 204)
            .unwrap();
        let made = ArchiveDoc::open_path(&out).unwrap();
        assert_eq!(made.entries[0].modified_unix, Some(1_709_251_199));
        assert!(api
            .create_archive(&[src], &out, CreateSpec::default(), true, 205)
            .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn create_archive_sources_confined_and_not_sensitive() {
        // Regression: create_archive confined only the output.
        // Sources could be anywhere on disk, so archiving
        // `~/.env` (or a tree holding one) into the granted
        // root laundered it under a benign archive name.
        let base = tempdir("create-confine");
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(".env"), b"SECRET").unwrap();
        std::fs::write(outside.join("plain.txt"), b"plain").unwrap();
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("main.txt"), b"m").unwrap();
        std::fs::write(proj.join(".env"), b"SECRET").unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(sample_archive(), Some(root.clone()), perms);
        for (i, src) in [
            outside.join(".env"),
            outside.join("plain.txt"),
            proj.clone(),
            root.join(".env"),
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(root.join(".env"), b"SECRET").unwrap();
            let out = root.join(format!("made{i}.zip"));
            assert!(
                api.create_archive(
                    std::slice::from_ref(src),
                    &out,
                    CreateSpec::default(),
                    true,
                    300 + i as i64
                )
                .is_err(),
                "source {} must be refused",
                src.display()
            );
            assert!(!out.exists(), "refused create must write nothing");
        }
        // A benign in-root source still archives.
        let ok_src = root.join("note.txt");
        std::fs::write(&ok_src, b"hello").unwrap();
        api.create_archive(
            &[ok_src],
            &root.join("ok.zip"),
            CreateSpec::default(),
            true,
            310,
        )
        .unwrap();
        // Extracting into a credential subtree plants secrets.
        assert!(api
            .extract(None, &root.join(".ssh"), Overwrite::Skip, true, 311)
            .is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn archive_dest_and_source_symlinks_judged_by_target() {
        use std::os::unix::fs::symlink;
        let base = tempdir("symlink-confine");
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"s").unwrap();
        std::fs::write(root.join(".env"), b"SECRET").unwrap();
        symlink(&outside, root.join("escape")).unwrap();
        symlink(".env", root.join("notes.txt")).unwrap();
        symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: true,
            can_control: true,
            can_overwrite: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(sample_archive(), Some(root.clone()), perms);
        // Destination through a symlinked dir lands outside.
        assert!(api
            .extract(None, &root.join("escape/out"), Overwrite::Skip, true, 400)
            .is_err());
        assert!(!outside.join("out").exists());
        // Benign-named source symlinks to a secret / outside.
        for (i, src) in [root.join("notes.txt"), root.join("link.txt")]
            .iter()
            .enumerate()
        {
            let out = root.join(format!("made{i}.zip"));
            assert!(api
                .create_archive(
                    std::slice::from_ref(src),
                    &out,
                    CreateSpec::default(),
                    true,
                    401 + i as i64
                )
                .is_err());
            assert!(!out.exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn convert_confined_confirmed_and_never_strips_encryption() {
        let root = tempdir("convert");
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(sample_archive(), Some(root.clone()), perms);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "convert" && a.allowed));
        let out = root.join("sample-converted.7z");
        // Unconfirmed and outside-root conversions refuse.
        assert!(api
            .convert(
                None,
                &out,
                CreateSpec {
                    format: crate::CreateFormat::SevenZip,
                    level: crate::CompressionLevel::Normal
                },
                false,
                500
            )
            .is_err());
        assert!(api
            .convert(
                None,
                Path::new("/tmp/elsewhere.7z"),
                CreateSpec::default(),
                true,
                501
            )
            .is_err());
        assert!(!out.exists());
        let report = api
            .convert(
                None,
                &out,
                CreateSpec {
                    format: crate::CreateFormat::SevenZip,
                    level: crate::CompressionLevel::Normal,
                },
                true,
                502,
            )
            .unwrap();
        assert_eq!(report.verified_entries, 6);
        assert!(ArchiveDoc::open_path(&out)
            .unwrap()
            .test_integrity()
            .is_clean());
        // Never overwrites its own output.
        assert!(api
            .convert(None, &out, CreateSpec::default(), true, 503)
            .is_err());
        // Encrypted entries refuse outright (no password held,
        // no silent de-protection).
        const HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
        let bytes: Vec<u8> = (0..HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
            .collect();
        let mut enc = AgentApi::new(
            ArchiveDoc::open_bytes("stored.zip".into(), bytes).unwrap(),
            Some(root.clone()),
            perms,
        );
        let enc_out = root.join("stored-converted.zip");
        let err = enc
            .convert(None, &enc_out, CreateSpec::default(), true, 504)
            .unwrap_err();
        assert!(err.contains("never strips encryption"), "{err}");
        assert!(!enc_out.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_page_reports_truncation_and_audit_is_bounded() {
        // 1005 tiny entries: list_page must say it truncated.
        let items: Vec<crate::CreateItem> = (0..1005)
            .map(|i| crate::CreateItem {
                archive_name: format!("f{i:04}.txt"),
                data: b"x".to_vec(),
                is_dir: false,
                modified_unix: None,
            })
            .collect();
        let bytes = crate::create_archive(CreateSpec::default(), &items).unwrap();
        let doc = ArchiveDoc::open_bytes("many.zip".into(), bytes).unwrap();
        let mut api = AgentApi::new(doc, None, AgentPermissions::default());
        let page = api.list_page("").unwrap();
        assert_eq!(page.entries.len(), MAX_AGENT_LIST_ENTRIES);
        assert_eq!(page.total_matched, 1005);
        assert!(page.truncated);
        let page = api.list_page("f0001").unwrap();
        assert_eq!((page.total_matched, page.truncated), (1, false));
        assert!(api.list_page(&"x".repeat(5000)).is_err());
        // Audit ring: bounded, drops counted, control chars in
        // archive-controlled names cannot inject log lines.
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            api.log(i as i64, "test", format!("line\nbreak {i}"), true, "none");
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 5);
        assert!(api.audit().iter().all(|e| !e.detail.contains('\n')));
    }
    #[test]
    fn edit_confined_confirmed_and_never_strips_encryption() {
        let root = tempdir("edit");
        std::fs::write(root.join("added.txt"), b"added").unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_read_content: false,
            can_control: true,
            can_overwrite: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(sample_archive(), Some(root.clone()), perms);
        assert!(api.actions().iter().any(|a| a.name == "edit" && a.allowed));
        let out = root.join("sample-edited.zip");
        let ops = vec![
            AgentEditOp::Rename {
                index: 1,
                new_name: "renamed.txt".into(),
            },
            AgentEditOp::Add {
                path: root.join("added.txt"),
            },
        ];
        // Unconfirmed refuses; nothing written.
        assert!(api
            .edit(&ops, &out, CreateSpec::default(), false, 600)
            .is_err());
        assert!(!out.exists());
        // Rename onto a credential name refuses.
        let bad = vec![AgentEditOp::Rename {
            index: 1,
            new_name: ".env".into(),
        }];
        assert!(api
            .edit(&bad, &out, CreateSpec::default(), true, 601)
            .is_err());
        // Add source outside the root refuses.
        let outside = vec![AgentEditOp::Add {
            path: PathBuf::from("/etc/hostname"),
        }];
        assert!(api
            .edit(&outside, &out, CreateSpec::default(), true, 602)
            .is_err());
        assert!(!out.exists());
        let report = api
            .edit(&ops, &out, CreateSpec::default(), true, 603)
            .unwrap();
        assert_eq!(report.renamed, 1);
        assert_eq!(report.added, 1);
        let doc = ArchiveDoc::open_path(&out).unwrap();
        assert!(doc.entries.iter().any(|e| e.name == "renamed.txt"));
        assert!(doc.entries.iter().any(|e| e.name == "added.txt"));
        assert!(doc.test_integrity().is_clean());
        // Never overwrites.
        assert!(api
            .edit(&ops, &out, CreateSpec::default(), true, 604)
            .is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
