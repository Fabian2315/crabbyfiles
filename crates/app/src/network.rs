//! Network locations: browse SMB / WebDAV / FTP / SFTP / HTTP(S)
//! servers in a virtual listing, on top of the core clients
//! (`crabby_core::net`, `crabby_core::smb`, `crabby_core::sftp`).
//! Std-only, no dependencies above the OS.
//!
//! Saved connections (name, protocol, URL, username) persist in
//! `network.toml` in the config dir. **Passwords are never written to
//! disk** — they live only in memory for the running session
//! (`NetworkState::session_passwords`), so reconnecting after a restart
//! asks for the password again.
//!
//! Every operation (connect, browse, transfer, delete, rename,
//! new folder) runs on a worker thread behind a modal progress
//! dialog (shared `JobWorker` machinery with File Tools and
//! archive jobs): the live session moves to the worker and back,
//! input is gated while it runs (Esc/Cancel only), tree walks
//! report per-item progress and stop between items, and single
//! transfers / connects / listings — which the protocols cannot
//! interrupt mid-flight — check cancellation before and after,
//! discarding a result the user cancelled during the wait (core
//! timeouts bound the wait; the dialog says so). Host-key
//! prompts stay modal on the UI thread after the worker reports
//! the presented key; session passwords move with the job, are
//! scrubbed on failure/cancel, and are never logged or saved.
//! Remote delete is confirmation-gated (permanent, no trash).
//!
//! Honest limits: HTTP(S) listings are read-only autoindex
//! parsing, and uploads/downloads are whole-file in memory. Folder paste-upload and Ctrl+D folder
//! download recurse on every protocol (FTP via the core
//! MKD/STOR and LIST/RETR walks; WebDAV/SFTP/SMB/HTTP-download via
//! the protocol-neutral tree walker below, each with per-item
//! errors, merge-into-existing folders, symlink/unsafe-name skips,
//! and depth/entry caps). Recursive folder delete likewise walks
//! bottom-up on FTP/SFTP/SMB; WebDAV DELETE stays the single
//! recursive server operation. SMB signing (incl. 3.1.1 preauth
//! integrity) and SMB 3.x encryption are implemented in core and
//! used whenever the server enables/requires them; Settings →
//! System can additionally require them for every share.

use crate::explorer_depth::{
    draw_job_progress, spawn_job, wrap_two_lines, JobPoll, JobWorker, ProgressUnit,
};
use crate::*;
use crabby_core::net::{
    percent_decode, percent_encode, DavClient, DavEntry, FtpClient, FtpDownloadReport, FtpEntry,
    FtpUploadReport, NetError,
};
use crabby_core::sftp::{
    assess_known_host, format_known_host_line, parse_ed25519_private_key, parse_known_hosts,
    HostKeyAssessment, HostKeyInfo, KnownHost, SftpAuth, SftpClient, SftpEntry, SftpError,
    SftpOptions,
};
use crabby_core::smb::{self, DirEntry as SmbDirEntry};
use crabby_core::{HttpClient, NtlmCredentials, SmbClient, SmbOptions, Url};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Protocol {
    Smb,
    WebDav,
    Ftp,
    Sftp,
    Http,
}

impl Protocol {
    pub(crate) const ALL: [Protocol; 5] = [
        Protocol::Smb,
        Protocol::WebDav,
        Protocol::Ftp,
        Protocol::Sftp,
        Protocol::Http,
    ];
    pub(crate) fn label(self) -> &'static str {
        match self {
            Protocol::Smb => "SMB",
            Protocol::WebDav => "WebDAV",
            Protocol::Ftp => "FTP",
            Protocol::Sftp => "SFTP",
            Protocol::Http => "HTTP",
        }
    }
    pub(crate) fn id(self) -> &'static str {
        match self {
            Protocol::Smb => "smb",
            Protocol::WebDav => "webdav",
            Protocol::Ftp => "ftp",
            Protocol::Sftp => "sftp",
            Protocol::Http => "http",
        }
    }
    pub(crate) fn from_id(id: &str) -> Option<Protocol> {
        Protocol::ALL.into_iter().find(|p| p.id() == id)
    }
    /// Example URL shown in the connect dialog.
    fn example(self) -> &'static str {
        match self {
            Protocol::Smb => "smb://server/share",
            Protocol::WebDav => "https://server.example/dav",
            Protocol::Ftp => "ftp://ftp.example/pub",
            Protocol::Sftp => "sftp://user@server.example/home/user",
            Protocol::Http => "https://example.com/files/",
        }
    }
    fn writable(self) -> bool {
        self != Protocol::Http
    }
}

/// A saved connection. Deliberately has **no password field**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedConnection {
    pub name: String,
    pub protocol: Protocol,
    /// URL with any password stripped from userinfo.
    pub url: String,
    pub username: String,
}

impl SavedConnection {
    fn key(&self) -> String {
        format!("{}|{}|{}", self.protocol.id(), self.url, self.username)
    }
}

/// One entry in a remote listing, protocol-neutral.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    /// Symlink / reparse point where the protocol reports it
    /// (FTP LIST, SFTP mode bits, SMB reparse attribute).
    /// Recursive walks never follow these below the selected
    /// folder, so link cycles cannot loop the walk.
    pub is_symlink: bool,
    pub size: u64,
    /// Unix seconds; 0 when the protocol/server doesn't provide it.
    pub modified_unix: i64,
}

impl RemoteEntry {
    fn kind_label(&self) -> String {
        if self.is_dir {
            i18n::t("kind.folder")
        } else {
            let ext = self
                .name
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            i18n::kind_label(crabby_core::Kind::from_extension(&ext))
        }
    }
}

// ---- pure mapping helpers (unit-tested) ----------------------------------

/// `dir/name`, or `name (2)` / `stem (2).ext` when taken, so a
/// download never overwrites a local file. Folders and dotfiles
/// keep their whole name as the stem.
fn unique_download_path(dir: &Path, name: &str, is_dir: bool) -> PathBuf {
    let (stem, ext) = if is_dir {
        (name, String::new())
    } else {
        match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
            _ => (name, String::new()),
        }
    };
    let mut candidate = dir.join(format!("{stem}{ext}"));
    let mut n = 2;
    while candidate.exists() {
        candidate = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    candidate
}

/// Join a remote directory path (`""` = root) with a child name.
pub(crate) fn join_remote(dir: &str, name: &str) -> String {
    let dir = dir.trim_matches('/');
    if dir.is_empty() {
        name.trim_matches('/').to_string()
    } else {
        format!("{dir}/{}", name.trim_matches('/'))
    }
}

/// Parent of a remote path; `None` at the root.
pub(crate) fn parent_remote(path: &str) -> Option<String> {
    let path = path.trim_matches('/');
    match path.rfind('/') {
        Some(i) => Some(path[..i].to_string()),
        None if path.is_empty() => None,
        None => Some(String::new()),
    }
}

/// Strip the password (and username) from a URL's userinfo for storage.
/// Returns (clean_url, username_from_url).
pub(crate) fn strip_url_credentials(raw: &str) -> (String, Option<String>) {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return (raw.to_string(), None);
    };
    let (authority, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let user = userinfo.split(':').next().unwrap_or("");
            (
                format!("{scheme}://{hostport}{tail}"),
                if user.is_empty() {
                    None
                } else {
                    Some(percent_decode(user))
                },
            )
        }
        None => (raw.to_string(), None),
    }
}

/// Infer the protocol from an explicit URL scheme. `http(s)` is
/// ambiguous (WebDAV vs plain HTTP listing) and returns `None` so the
/// dialog's selected protocol decides.
pub(crate) fn protocol_from_url(raw: &str) -> Option<Protocol> {
    let scheme = raw.split("://").next()?.to_ascii_lowercase();
    match scheme.as_str() {
        "smb" | "cifs" => Some(Protocol::Smb),
        "ftp" => Some(Protocol::Ftp),
        "sftp" | "ssh" => Some(Protocol::Sftp),
        "dav" | "davs" | "webdav" | "webdavs" => Some(Protocol::WebDav),
        _ => None,
    }
}

/// Normalize a user-typed address into a full URL for `protocol`:
/// adds the scheme when missing and maps dav://→http:// etc.
pub(crate) fn normalize_url(protocol: Protocol, raw: &str) -> String {
    let raw = raw.trim();
    if let Some((scheme, rest)) = raw.split_once("://") {
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "dav" | "webdav" => "http".to_string(),
            "davs" | "webdavs" => "https".to_string(),
            "cifs" => "smb".to_string(),
            "ssh" => "sftp".to_string(),
            other => other.to_string(),
        };
        format!("{scheme}://{rest}")
    } else {
        let scheme = match protocol {
            Protocol::Smb => "smb",
            Protocol::Ftp => "ftp",
            Protocol::Sftp => "sftp",
            Protocol::WebDav | Protocol::Http => "https",
        };
        format!("{scheme}://{raw}")
    }
}

pub(crate) fn dav_to_remote(entries: &[DavEntry], dir: &str) -> Vec<RemoteEntry> {
    // PROPFIND depth-1 includes the collection itself; drop the entry
    // whose name matches the directory's own last segment when it is
    // the first/self entry (href ends with the dir path).
    let dir_trim = dir.trim_matches('/');
    entries
        .iter()
        .enumerate()
        .filter(|(idx, e)| {
            let href = e.href.trim_matches('/');
            // Self entry: href path ends with the requested dir (or is
            // empty/root) and it is a collection.
            !(e.is_collection
                && (href.is_empty()
                    || (!dir_trim.is_empty() && href.ends_with(dir_trim))
                    || (dir_trim.is_empty()
                        && href.rsplit('/').count() <= 1
                        && entries.len() > 1
                        && *idx == 0)))
        })
        .filter(|(_, e)| !e.display_name.is_empty())
        .map(|(_, e)| RemoteEntry {
            name: e.display_name.clone(),
            is_dir: e.is_collection,
            is_symlink: false, // WebDAV has no link type in PROPFIND
            size: e.content_length.unwrap_or(0),
            modified_unix: e.last_modified.as_deref().map(parse_http_date).unwrap_or(0),
        })
        .collect()
}

pub(crate) fn ftp_to_remote(entries: &[FtpEntry]) -> Vec<RemoteEntry> {
    entries
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| RemoteEntry {
            name: e.name.clone(),
            is_dir: e.is_dir,
            is_symlink: e.is_symlink,
            size: e.size,
            // MLSD listings carry a UTC modify timestamp; LIST
            // dates are locale-ish text, so they stay 0 (unknown)
            // rather than inventing an instant.
            modified_unix: e.modified_unix.unwrap_or(0).max(0),
        })
        .collect()
}

pub(crate) fn smb_to_remote(entries: &[SmbDirEntry]) -> Vec<RemoteEntry> {
    entries
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| RemoteEntry {
            name: e.name.clone(),
            is_dir: e.is_dir,
            // FILE_ATTRIBUTE_REPARSE_POINT
            is_symlink: e.file_attributes & 0x400 != 0,
            size: e.size,
            modified_unix: e.modified_unix().max(0),
        })
        .collect()
}

pub(crate) fn sftp_to_remote(entries: &[SftpEntry]) -> Vec<RemoteEntry> {
    entries
        .iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| RemoteEntry {
            name: e.name.clone(),
            is_dir: e.is_dir(),
            is_symlink: e.attrs.is_symlink(),
            size: e.size(),
            modified_unix: e.modified_unix().max(0),
        })
        .collect()
}

/// Parse an HTTP autoindex page (Apache/nginx `autoindex` style):
/// collect `<a href="...">` links, skipping parent/sort/query links.
/// Trailing `/` marks a folder.
pub(crate) fn parse_http_listing(html: &str) -> Vec<RemoteEntry> {
    let mut out: Vec<RemoteEntry> = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut rest = lower.as_str();
    let mut orig_rest = html;
    while let Some(pos) = rest.find("href") {
        rest = &rest[pos + 4..];
        orig_rest = &orig_rest[pos + 4..];
        let trimmed = rest.trim_start();
        let skipped = rest.len() - trimmed.len();
        rest = trimmed;
        orig_rest = &orig_rest[skipped..];
        if !rest.starts_with('=') {
            continue;
        }
        rest = rest[1..].trim_start();
        orig_rest = orig_rest[1..].trim_start();
        let (href, consumed) =
            if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
                match rest[1..].find(q) {
                    Some(end) => (&orig_rest[1..1 + end], end + 2),
                    None => break,
                }
            } else {
                let end = rest
                    .find(|c: char| c.is_whitespace() || c == '>')
                    .unwrap_or(rest.len());
                (&orig_rest[..end], end)
            };
        rest = &rest[consumed.min(rest.len())..];
        orig_rest = &orig_rest[consumed.min(orig_rest.len())..];
        let href = href.trim();
        if href.is_empty()
            || href.starts_with('?')
            || href.starts_with('#')
            || href == "../"
            || href == ".."
            || href.contains("://")
            || href.starts_with("mailto:")
        {
            continue;
        }
        let is_dir = href.ends_with('/');
        let name = percent_decode(href.trim_matches('/'));
        // Only direct children (no nested paths), no dot-segments.
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        if out.iter().any(|e: &RemoteEntry| e.name == name) {
            continue;
        }
        out.push(RemoteEntry {
            name,
            is_dir,
            is_symlink: false,
            size: 0,
            modified_unix: 0,
        });
    }
    out
}

/// Best-effort RFC 1123 date → unix seconds (WebDAV getlastmodified).
pub(crate) fn parse_http_date(s: &str) -> i64 {
    // "Wed, 21 Oct 2015 07:28:00 GMT"
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 5 {
        return 0;
    }
    let day: i64 = parts[1].parse().unwrap_or(0);
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return 0,
    };
    let year: i64 = parts[3].parse().unwrap_or(0);
    let mut hms = parts[4].split(':');
    let (h, m, sec): (i64, i64, i64) = (
        hms.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        hms.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        hms.next().and_then(|v| v.parse().ok()).unwrap_or(0),
    );
    if day == 0 || year < 1970 {
        return 0;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9).rem_euclid(12);
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + h * 3600 + m * 60 + sec
}

pub(crate) fn sort_remote(entries: &mut [RemoteEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| crabby_core::entry::natural_cmp(&a.name, &b.name))
    });
}

// ---- recursive folder transfer/delete (protocol-neutral) -----------------
//
// FTP recurses in core (`FtpClient::upload_dir` and friends, with
// FTP-specific session handling). Every other protocol recurses
// here, over the same single-item primitives the listing already
// uses, with the same contract: parents before children on
// upload/download, children before parents on delete, entries in
// name order, existing folders merged into, per-item failures in
// the report's `errors` while siblings proceed, symlinks below
// the selected folder never followed, unsafe server-supplied
// names skipped instead of escaping the local folder or being
// sent back as paths, and depth/entry caps so a hostile or
// looping listing cannot keep the client busy forever. Only
// upfront validation returns `Err`.

/// Outcome of a recursive folder upload (any protocol).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteUploadReport {
    pub files_uploaded: usize,
    pub dirs_created: usize,
    /// Remote directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_uploaded: u64,
    pub errors: Vec<String>,
    /// Cancellation stopped the walk between items; counts
    /// describe what was already transferred.
    pub cancelled: bool,
}

impl From<FtpUploadReport> for RemoteUploadReport {
    fn from(r: FtpUploadReport) -> Self {
        Self {
            files_uploaded: r.files_uploaded,
            dirs_created: r.dirs_created,
            dirs_existing: r.dirs_existing,
            bytes_uploaded: r.bytes_uploaded,
            errors: r.errors,
            cancelled: r.cancelled,
        }
    }
}

/// Outcome of a recursive folder download (any protocol).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteDownloadReport {
    pub files_downloaded: usize,
    pub dirs_created: usize,
    /// Local directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_downloaded: u64,
    pub errors: Vec<String>,
    /// See [`RemoteUploadReport::cancelled`].
    pub cancelled: bool,
}

impl From<FtpDownloadReport> for RemoteDownloadReport {
    fn from(r: FtpDownloadReport) -> Self {
        Self {
            files_downloaded: r.files_downloaded,
            dirs_created: r.dirs_created,
            dirs_existing: r.dirs_existing,
            bytes_downloaded: r.bytes_downloaded,
            errors: r.errors,
            cancelled: r.cancelled,
        }
    }
}

/// Outcome of a recursive folder delete; a non-empty `errors`
/// means the folder (or part of it) is still on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteDeleteReport {
    pub files_deleted: usize,
    pub dirs_deleted: usize,
    pub errors: Vec<String>,
    /// See [`RemoteUploadReport::cancelled`]; parents of
    /// remaining contents are never removed.
    pub cancelled: bool,
}

const REMOTE_WALK_MAX_DEPTH: usize = 64;
const REMOTE_WALK_MAX_ENTRIES: usize = 100_000;

/// The single-item operations the tree walker needs, addressed by
/// path relative to the connection root (`""` = root), matching
/// `RemoteSession`'s own addressing. Implemented by the live
/// session and by an in-memory fake in tests.
trait RemoteTreeOps {
    fn tree_list(&mut self, rel: &str) -> Result<Vec<RemoteEntry>, String>;
    fn tree_download(&mut self, rel: &str) -> Result<Vec<u8>, String>;
    fn tree_upload(&mut self, rel: &str, data: &[u8]) -> Result<(), String>;
    fn tree_mkdir(&mut self, rel: &str) -> Result<(), String>;
    /// Delete one file/link, or one (already emptied) directory
    /// when `is_dir`. Never recursive itself.
    fn tree_delete(&mut self, rel: &str, is_dir: bool) -> Result<(), String>;
}

/// A server-supplied child name is safe to join onto a local or
/// remote path only when it is a single plain component.
fn remote_child_name_ok(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0', '\r', '\n'])
}

#[derive(Default)]
struct RemoteWalkBudget {
    taken: usize,
}

impl RemoteWalkBudget {
    fn take(&mut self) -> bool {
        self.taken += 1;
        self.taken <= REMOTE_WALK_MAX_ENTRIES
    }
}

fn upload_tree(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    local: &Path,
    reject_backslash: bool,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<RemoteUploadReport, String> {
    if rel.is_empty() || rel.contains(['\0', '\r', '\n']) {
        return Err(format!("bad remote upload path: {rel:?}"));
    }
    let metadata = std::fs::metadata(local).map_err(|e| e.to_string())?;
    if !metadata.is_dir() {
        return Err(format!("not a directory: {}", local.display()));
    }
    let mut report = RemoteUploadReport::default();
    let mut budget = RemoteWalkBudget::default();
    upload_tree_inner(
        ops,
        rel,
        local,
        0,
        reject_backslash,
        &mut budget,
        &mut report,
        progress,
    );
    Ok(report)
}

fn upload_tree_inner(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    local: &Path,
    depth: usize,
    reject_backslash: bool,
    budget: &mut RemoteWalkBudget,
    report: &mut RemoteUploadReport,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) {
    if report.cancelled {
        return;
    }
    if depth > REMOTE_WALK_MAX_DEPTH {
        report.errors.push(format!(
            "{rel}: skipped, deeper than {REMOTE_WALK_MAX_DEPTH} levels"
        ));
        return;
    }
    // Create the remote folder, or merge into it when it is
    // already there. A refused mkdir is only "already exists"
    // when listing the folder proves it is a usable directory,
    // so a permission refusal (or a file in the way) is never
    // mistaken for a merge.
    match ops.tree_mkdir(rel) {
        Ok(()) => report.dirs_created += 1,
        Err(mkdir_err) => match ops.tree_list(rel) {
            Ok(_) => report.dirs_existing += 1,
            Err(_) => {
                report.errors.push(format!("{rel}: {mkdir_err}"));
                return;
            }
        },
    }
    let entries = match std::fs::read_dir(local) {
        Ok(entries) => entries,
        Err(e) => {
            report.errors.push(format!("{}: {e}", local.display()));
            return;
        }
    };
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|e| e.as_ref().map(|e| e.file_name()).unwrap_or_default());
    for entry in entries {
        if !progress(
            (report.files_uploaded + report.dirs_created + report.dirs_existing) as u64,
            0,
        ) {
            report.cancelled = true;
            return;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                report.errors.push(format!("{}: {e}", local.display()));
                continue;
            }
        };
        if !budget.take() {
            report.errors.push(format!(
                "{rel}: stopped, more than {REMOTE_WALK_MAX_ENTRIES} entries"
            ));
            return;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            report.errors.push(format!(
                "{}: skipped, name is not valid UTF-8",
                entry.path().display()
            ));
            continue;
        };
        if name.contains(['\0', '\r', '\n']) || (reject_backslash && name.contains('\\')) {
            report.errors.push(format!(
                "{}: skipped, name is not usable on this protocol",
                entry.path().display()
            ));
            continue;
        }
        let child_rel = join_remote(rel, name);
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(e) => {
                report.errors.push(format!("{child_rel}: {e}"));
                continue;
            }
        };
        if file_type.is_symlink() {
            report
                .errors
                .push(format!("{child_rel}: skipped, symlink not followed"));
        } else if file_type.is_dir() {
            upload_tree_inner(
                ops,
                &child_rel,
                &entry.path(),
                depth + 1,
                reject_backslash,
                budget,
                report,
                progress,
            );
        } else if file_type.is_file() {
            match std::fs::read(entry.path()) {
                Ok(data) => match ops.tree_upload(&child_rel, &data) {
                    Ok(()) => {
                        report.files_uploaded += 1;
                        report.bytes_uploaded += data.len() as u64;
                    }
                    Err(e) => report.errors.push(format!("{child_rel}: {e}")),
                },
                Err(e) => report.errors.push(format!("{child_rel}: {e}")),
            }
        } else {
            report
                .errors
                .push(format!("{child_rel}: skipped, not a regular file"));
        }
    }
}

fn download_tree(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    local: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<RemoteDownloadReport, String> {
    if rel.is_empty() || rel.contains(['\0', '\r', '\n']) {
        return Err(format!("bad remote download path: {rel:?}"));
    }
    if let Ok(metadata) = std::fs::metadata(local) {
        if !metadata.is_dir() {
            return Err(format!("not a directory: {}", local.display()));
        }
    }
    let mut report = RemoteDownloadReport::default();
    let mut budget = RemoteWalkBudget::default();
    download_tree_inner(ops, rel, local, 0, &mut budget, &mut report, progress);
    Ok(report)
}

fn download_tree_inner(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    local: &Path,
    depth: usize,
    budget: &mut RemoteWalkBudget,
    report: &mut RemoteDownloadReport,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) {
    if report.cancelled {
        return;
    }
    if depth > REMOTE_WALK_MAX_DEPTH {
        report.errors.push(format!(
            "{rel}: skipped, deeper than {REMOTE_WALK_MAX_DEPTH} levels"
        ));
        return;
    }
    let existed = local.is_dir();
    if let Err(e) = std::fs::create_dir_all(local) {
        report.errors.push(format!("{}: {e}", local.display()));
        return;
    }
    if existed {
        report.dirs_existing += 1;
    } else {
        report.dirs_created += 1;
    }
    let mut entries = match ops.tree_list(rel) {
        Ok(entries) => entries,
        Err(e) => {
            report.errors.push(format!("{rel}: {e}"));
            return;
        }
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut seen: Vec<String> = Vec::new();
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if !progress(
            (report.files_downloaded + report.dirs_created + report.dirs_existing) as u64,
            0,
        ) {
            report.cancelled = true;
            return;
        }
        if !budget.take() {
            report.errors.push(format!(
                "{rel}: stopped, more than {REMOTE_WALK_MAX_ENTRIES} entries"
            ));
            return;
        }
        if !remote_child_name_ok(&entry.name) {
            report.errors.push(format!(
                "{rel}: skipped entry with unsafe name {:?}",
                entry.name
            ));
            continue;
        }
        if seen.contains(&entry.name) {
            report.errors.push(format!(
                "{rel}/{}: skipped, duplicate name in listing",
                entry.name
            ));
            continue;
        }
        seen.push(entry.name.clone());
        let child_rel = join_remote(rel, &entry.name);
        let child_local = local.join(&entry.name);
        if entry.is_symlink {
            report
                .errors
                .push(format!("{child_rel}: skipped, symlink not followed"));
        } else if entry.is_dir {
            download_tree_inner(
                ops,
                &child_rel,
                &child_local,
                depth + 1,
                budget,
                report,
                progress,
            );
        } else if child_local.exists() {
            // Never overwrite a local file with a download.
            report.errors.push(format!(
                "{}: skipped, local file already exists",
                child_local.display()
            ));
        } else {
            match ops.tree_download(&child_rel) {
                Ok(data) => match std::fs::write(&child_local, &data) {
                    Ok(()) => {
                        report.files_downloaded += 1;
                        report.bytes_downloaded += data.len() as u64;
                    }
                    Err(e) => {
                        // Never leave a partial file claiming to
                        // be the download.
                        let _ = std::fs::remove_file(&child_local);
                        report
                            .errors
                            .push(format!("{}: {e}", child_local.display()));
                    }
                },
                Err(e) => report.errors.push(format!("{child_rel}: {e}")),
            }
        }
    }
}

fn delete_tree(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<RemoteDeleteReport, String> {
    let trimmed = rel.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || rel.contains(['\0', '\r', '\n']) {
        return Err(format!("bad remote delete path: {rel:?}"));
    }
    let mut report = RemoteDeleteReport::default();
    let mut budget = RemoteWalkBudget::default();
    delete_tree_inner(ops, trimmed, 0, &mut budget, &mut report, progress);
    Ok(report)
}

fn delete_tree_inner(
    ops: &mut dyn RemoteTreeOps,
    rel: &str,
    depth: usize,
    budget: &mut RemoteWalkBudget,
    report: &mut RemoteDeleteReport,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) {
    if report.cancelled {
        return;
    }
    if depth > REMOTE_WALK_MAX_DEPTH {
        report.errors.push(format!(
            "{rel}: skipped, deeper than {REMOTE_WALK_MAX_DEPTH} levels"
        ));
        return;
    }
    let errors_before = report.errors.len();
    let mut entries = match ops.tree_list(rel) {
        Ok(entries) => entries,
        Err(e) => {
            report.errors.push(format!("{rel}: {e}"));
            return;
        }
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut seen: Vec<String> = Vec::new();
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if !budget.take() {
            report.errors.push(format!(
                "{rel}: stopped, more than {REMOTE_WALK_MAX_ENTRIES} entries"
            ));
            return;
        }
        if !remote_child_name_ok(&entry.name) {
            report.errors.push(format!(
                "{rel}: skipped entry with unsafe name {:?}",
                entry.name
            ));
            continue;
        }
        if seen.contains(&entry.name) {
            report.errors.push(format!(
                "{rel}/{}: skipped, duplicate name in listing",
                entry.name
            ));
            continue;
        }
        if !progress((report.files_deleted + report.dirs_deleted) as u64, 0) {
            report.cancelled = true;
            return;
        }
        seen.push(entry.name.clone());
        let child = join_remote(rel, &entry.name);
        if entry.is_dir && !entry.is_symlink {
            delete_tree_inner(ops, &child, depth + 1, budget, report, progress);
        } else {
            // Files and links: the link itself is removed, never
            // followed. A directory reparse point still needs the
            // directory form on SMB, hence `entry.is_dir`.
            match ops.tree_delete(&child, entry.is_dir) {
                Ok(()) => report.files_deleted += 1,
                Err(e) => report.errors.push(format!("{child}: {e}")),
            }
        }
    }
    if report.cancelled {
        return;
    }
    if report.errors.len() > errors_before {
        report
            .errors
            .push(format!("{rel}: not removed, contents remain"));
        return;
    }
    match ops.tree_delete(rel, true) {
        Ok(()) => report.dirs_deleted += 1,
        Err(e) => report.errors.push(format!("{rel}: {e}")),
    }
}

// ---- saved connections persistence (no passwords, ever) ------------------

fn network_path() -> PathBuf {
    if let Some(p) = std::env::var_os("CRABBY_NETWORK_FILE") {
        return PathBuf::from(p);
    }
    settings::config_dir().join("network.toml")
}

pub(crate) fn serialize_saved(saved: &[SavedConnection]) -> String {
    let mut cfg = foundation::Config::new();
    for (i, c) in saved.iter().enumerate() {
        cfg.set(
            &format!("connection.{i}.name"),
            foundation::ConfigValue::String(c.name.clone()),
        );
        cfg.set(
            &format!("connection.{i}.protocol"),
            foundation::ConfigValue::String(c.protocol.id().to_string()),
        );
        cfg.set(
            &format!("connection.{i}.url"),
            foundation::ConfigValue::String(c.url.clone()),
        );
        cfg.set(
            &format!("connection.{i}.username"),
            foundation::ConfigValue::String(c.username.clone()),
        );
    }
    cfg.serialize()
}

pub(crate) fn parse_saved(text: &str) -> Vec<SavedConnection> {
    let Ok(cfg) = foundation::Config::parse(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..256 {
        let Some(url) = cfg.get_string(&format!("connection.{i}.url")) else {
            break;
        };
        let protocol = cfg
            .get_string(&format!("connection.{i}.protocol"))
            .and_then(Protocol::from_id)
            .unwrap_or(Protocol::WebDav);
        // Defence in depth: strip credentials even if a hand-edited
        // file contains them; never resurrect a stored password.
        let (url, _) = strip_url_credentials(url);
        out.push(SavedConnection {
            name: cfg
                .get_string(&format!("connection.{i}.name"))
                .map(|n| n.to_string())
                .unwrap_or_else(|| i18n::t("common.connection")),
            protocol,
            url,
            username: cfg
                .get_string(&format!("connection.{i}.username"))
                .unwrap_or("")
                .to_string(),
        });
    }
    out
}

fn load_saved() -> Vec<SavedConnection> {
    std::fs::read_to_string(network_path())
        .map(|t| parse_saved(&t))
        .unwrap_or_default()
}

fn store_saved(saved: &[SavedConnection]) {
    let path = network_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, serialize_saved(saved));
}

// ---- live session ----------------------------------------------------------

enum Client {
    Dav(DavClient),
    Ftp(FtpClient),
    Smb(Box<SmbClient>),
    Sftp(Box<SftpClient>),
    Http { client: HttpClient, base: Url },
}

/// A listing failure with its typed cause, so connect can
/// report unreachable / auth-refused distinctly instead of a
/// generic message. `message` is the user-facing text either
/// way.
pub(crate) struct OpError {
    pub message: String,
    pub auth_refused: bool,
    pub unreachable: bool,
}

impl OpError {
    fn classified(message: String, auth_refused: bool, unreachable: bool) -> Self {
        OpError {
            message,
            auth_refused,
            unreachable,
        }
    }
}

fn io_unreachable(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NotConnected
    )
}

/// (auth_refused, unreachable) for a core network error.
fn classify_net(e: &NetError) -> (bool, bool) {
    match e {
        NetError::Io(io) => (false, io_unreachable(io)),
        NetError::Ftp { code, .. } => (*code == 530, false),
        NetError::Http { status, .. } => (matches!(status, 401 | 403), false),
        _ => (false, false),
    }
}

fn classify_sftp(e: &SftpError) -> (bool, bool) {
    match e {
        SftpError::Io(io) => (false, io_unreachable(io)),
        SftpError::Auth(_) => (true, false),
        SftpError::Status { code, .. } => (*code == 3, false),
        _ => (false, false),
    }
}

fn classify_smb(e: &crabby_core::smb::SmbError) -> (bool, bool) {
    use crabby_core::smb::SmbError;
    match e {
        SmbError::Io(io) => (false, io_unreachable(io)),
        SmbError::Status(code) => (
            matches!(
                *code,
                crabby_core::smb::STATUS_LOGON_FAILURE | crabby_core::smb::STATUS_ACCESS_DENIED
            ),
            false,
        ),
        _ => (false, false),
    }
}

/// Result of a remote delete: fully/partially done (detail
/// text, empty when clean), or cancelled between items with
/// the count already deleted.
pub(crate) enum DeleteOutcome {
    Done(String),
    Cancelled { deleted: usize },
}

fn delete_report_outcome(
    files_deleted: usize,
    dirs_deleted: usize,
    errors: Vec<String>,
    cancelled: bool,
) -> Result<DeleteOutcome, String> {
    if cancelled {
        return Ok(DeleteOutcome::Cancelled {
            deleted: files_deleted + dirs_deleted,
        });
    }
    if errors.is_empty() {
        Ok(DeleteOutcome::Done(String::new()))
    } else if files_deleted + dirs_deleted == 0 {
        Err(i18n::tf(
            "net.delete_failed",
            &[("error", &errors.join("; "))],
        ))
    } else {
        Ok(DeleteOutcome::Done(i18n::tf(
            "net.deleted_partial",
            &[
                (
                    "count",
                    &i18n::fmt_int((files_deleted + dirs_deleted) as i64),
                ),
                ("errors", &errors.join("; ")),
            ],
        )))
    }
}

pub(crate) struct RemoteSession {
    pub name: String,
    pub protocol: Protocol,
    /// Display URL (no password).
    pub url: String,
    /// Current directory relative to the connection root ("" = root).
    pub dir: String,
    pub entries: Vec<RemoteEntry>,
    pub selected: Option<usize>,
    pub scroll: f32,
    pub status: String,
    client: Client,
    /// Inline rename editor for the selected entry (F2), if open.
    rename: Option<TextField>,
    /// Path prefix inside the share/server root (SMB share subpath,
    /// FTP initial dir, DAV/HTTP base path is in the client).
    root_prefix: String,
}

impl RemoteSession {
    fn full(&self, rel: &str) -> String {
        let joined = join_remote(&self.root_prefix, rel);
        // SFTP root prefixes can be absolute paths; join_remote
        // strips slashes, so restore the leading one.
        if self.root_prefix.starts_with('/') {
            format!("/{joined}")
        } else {
            joined
        }
    }

    fn list(&mut self, dir: &str) -> Result<Vec<RemoteEntry>, OpError> {
        let full_dir = self.full(dir);
        let mut entries = match &mut self.client {
            Client::Dav(dav) => {
                let raw = dav.propfind(dir, 1).map_err(|e| {
                    let (auth, unreachable) = classify_net(&e);
                    OpError::classified(
                        i18n::tf(
                            "net.list_failed",
                            &[("protocol", "WebDAV"), ("error", &e.to_string())],
                        ),
                        auth,
                        unreachable,
                    )
                })?;
                dav_to_remote(&raw, dir)
            }
            Client::Ftp(ftp) => {
                let path = full_dir.clone();
                let raw = ftp.list(Some(&format!("/{path}"))).map_err(|e| {
                    let (auth, unreachable) = classify_net(&e);
                    OpError::classified(
                        i18n::tf(
                            "net.list_failed",
                            &[("protocol", "FTP"), ("error", &e.to_string())],
                        ),
                        auth,
                        unreachable,
                    )
                })?;
                ftp_to_remote(&raw)
            }
            Client::Smb(smb) => {
                let path = full_dir.replace('/', "\\");
                let raw = smb.list(&path).map_err(|e| {
                    let (auth, unreachable) = classify_smb(&e);
                    OpError::classified(
                        i18n::tf(
                            "net.list_failed",
                            &[("protocol", "SMB"), ("error", &e.to_string())],
                        ),
                        auth,
                        unreachable,
                    )
                })?;
                smb_to_remote(&raw)
            }
            Client::Sftp(sftp) => {
                let raw = sftp.list(&full_dir).map_err(|e| {
                    let (auth, unreachable) = classify_sftp(&e);
                    OpError::classified(
                        i18n::tf(
                            "net.list_failed",
                            &[("protocol", "SFTP"), ("error", &e.to_string())],
                        ),
                        auth,
                        unreachable,
                    )
                })?;
                sftp_to_remote(&raw)
            }
            Client::Http { client, base } => {
                let mut url = base.clone();
                let base_path = base.path.trim_end_matches('/');
                url.path = if dir.is_empty() {
                    format!("{base_path}/")
                } else {
                    format!("{base_path}/{}/", percent_encode(dir))
                };
                let url_string = format!("{}://{}{}", url.scheme, url.host_header(), url.path);
                let resp = client.get(&url_string).map_err(|e| {
                    let (auth, unreachable) = classify_net(&e);
                    OpError::classified(
                        i18n::tf(
                            "net.list_failed",
                            &[("protocol", "HTTP"), ("error", &e.to_string())],
                        ),
                        auth,
                        unreachable,
                    )
                })?;
                if !resp.is_success() {
                    return Err(OpError::classified(
                        format!("HTTP {} {}", resp.status, resp.reason),
                        matches!(resp.status, 401 | 403),
                        false,
                    ));
                }
                parse_http_listing(&resp.text())
            }
        };
        sort_remote(&mut entries);
        Ok(entries)
    }

    fn refresh(&mut self) {
        match self.list(&self.dir.clone()) {
            Ok(entries) => {
                self.status = String::new(); // status bar shows the count
                self.entries = entries;
                self.selected = None;
                self.scroll = 0.0;
            }
            Err(e) => self.status = e.message,
        }
    }

    fn download(&mut self, rel: &str) -> Result<Vec<u8>, String> {
        let full = self.full(rel);
        match &mut self.client {
            Client::Dav(dav) => dav
                .get(rel)
                .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => ftp
                .retr(&format!("/{}", full))
                .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())])),
            Client::Smb(smb) => smb
                .read_file(&full.replace('/', "\\"))
                .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => sftp
                .read_file(&full)
                .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())])),
            Client::Http { client, base } => {
                let url = format!(
                    "{}://{}{}/{}",
                    base.scheme,
                    base.host_header(),
                    base.path.trim_end_matches('/'),
                    percent_encode(rel)
                );
                let resp = client
                    .get(&url)
                    .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())]))?;
                if resp.is_success() {
                    Ok(resp.body)
                } else {
                    Err(format!("HTTP {} {}", resp.status, resp.reason))
                }
            }
        }
    }

    fn upload(&mut self, rel: &str, data: &[u8]) -> Result<(), String> {
        let full = self.full(rel);
        match &mut self.client {
            Client::Dav(dav) => dav
                .put(rel, data)
                .map_err(|e| i18n::tf("net.upload_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => ftp
                .stor(&format!("/{}", full), data)
                .map_err(|e| i18n::tf("net.upload_failed", &[("error", &e.to_string())])),
            Client::Smb(smb) => smb
                .write_file(&full.replace('/', "\\"), data)
                .map_err(|e| i18n::tf("net.upload_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => sftp
                .write_file(&full, data)
                .map_err(|e| i18n::tf("net.upload_failed", &[("error", &e.to_string())])),
            Client::Http { .. } => Err(i18n::t("net.http_read_only")),
        }
    }

    /// Recursively upload a local folder tree: FTP via the core
    /// MKD + STOR walk, WebDAV/SFTP/SMB via the protocol-neutral
    /// tree walker. HTTP is read-only. The report carries
    /// per-file errors for partial uploads.
    fn upload_dir(
        &mut self,
        rel: &str,
        local: &Path,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<RemoteUploadReport, String> {
        if self.protocol == Protocol::Http {
            return Err(i18n::t("net.http_read_only"));
        }
        if self.protocol == Protocol::Ftp {
            let full = self.full(rel);
            return match &mut self.client {
                Client::Ftp(ftp) => ftp
                    .upload_dir_progress(local, &format!("/{}", full), progress)
                    .map(RemoteUploadReport::from)
                    .map_err(|e| i18n::tf("net.upload_failed", &[("error", &e.to_string())])),
                _ => unreachable!("protocol/client mismatch"),
            };
        }
        // Backslash is a path separator on SMB, so a local name
        // containing one cannot be represented there.
        let reject_backslash = self.protocol == Protocol::Smb;
        upload_tree(self, rel, local, reject_backslash, progress)
    }

    /// Recursively download a remote folder tree into `local`:
    /// FTP via the core LIST + RETR walk, every other protocol
    /// (HTTP autoindex included) via the tree walker. The report
    /// carries per-file errors for partial downloads.
    fn download_dir(
        &mut self,
        rel: &str,
        local: &Path,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<RemoteDownloadReport, String> {
        if self.protocol == Protocol::Ftp {
            let full = self.full(rel);
            return match &mut self.client {
                Client::Ftp(ftp) => ftp
                    .download_dir_progress(&format!("/{}", full), local, progress)
                    .map(RemoteDownloadReport::from)
                    .map_err(|e| i18n::tf("net.download_failed", &[("error", &e.to_string())])),
                _ => unreachable!("protocol/client mismatch"),
            };
        }
        download_tree(self, rel, local, progress)
    }

    /// Delete `rel`. Ok carries a status detail when the delete
    /// was partial (recursive folder delete that left items
    /// behind); an empty detail means fully deleted. Folder
    /// delete recurses bottom-up on FTP (core walk) and SFTP/SMB
    /// (tree walker; their single operations only remove empty
    /// folders); WebDAV DELETE is recursive server-side. A
    /// symlink/reparse folder is deleted as a link, never walked.
    fn delete(
        &mut self,
        rel: &str,
        is_dir: bool,
        is_symlink: bool,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<DeleteOutcome, String> {
        if is_dir && !is_symlink && matches!(self.protocol, Protocol::Sftp | Protocol::Smb) {
            let report = delete_tree(self, rel, progress)
                .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e)]))?;
            return Ok(delete_report_outcome(
                report.files_deleted,
                report.dirs_deleted,
                report.errors,
                report.cancelled,
            )?);
        }
        let full = self.full(rel);
        match &mut self.client {
            Client::Dav(dav) => dav
                .delete(rel)
                .map(|()| DeleteOutcome::Done(String::new()))
                .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => {
                if is_dir {
                    // Recursive LIST/DELE/RMD walk: a non-empty
                    // folder is emptied bottom-up. Items the
                    // server refuses stay behind and are named
                    // in the detail, never claimed deleted.
                    let report = ftp
                        .remove_dir_recursive_progress(&format!("/{}", full), progress)
                        .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())]))?;
                    delete_report_outcome(
                        report.files_deleted,
                        report.dirs_deleted,
                        report.errors,
                        report.cancelled,
                    )
                } else {
                    ftp.delete(&format!("/{}", full))
                        .map(|()| DeleteOutcome::Done(String::new()))
                        .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())]))
                }
            }
            Client::Smb(smb) => smb
                .delete_path(&full.replace('/', "\\"), is_dir)
                .map(|()| DeleteOutcome::Done(String::new()))
                .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => if is_dir {
                sftp.rmdir(&full)
            } else {
                sftp.remove(&full)
            }
            .map(|()| DeleteOutcome::Done(String::new()))
            .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Http { .. } => Err(i18n::t("net.http_read_only")),
        }
    }

    fn mkdir(&mut self, rel: &str) -> Result<(), String> {
        let full = self.full(rel);
        match &mut self.client {
            Client::Dav(dav) => dav
                .mkcol(rel)
                .map_err(|e| i18n::tf("net.new_folder_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => ftp
                .mkdir(&format!("/{}", full))
                .map_err(|e| i18n::tf("net.new_folder_failed", &[("error", &e.to_string())])),
            Client::Smb(smb) => smb
                .mkdir(&full.replace('/', "\\"))
                .map_err(|e| i18n::tf("net.new_folder_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => sftp
                .mkdir(&full)
                .map_err(|e| i18n::tf("net.new_folder_failed", &[("error", &e.to_string())])),
            Client::Http { .. } => Err(i18n::t("net.http_read_only")),
        }
    }
    /// Rename `rel` to `new_name` in the same directory. WebDAV
    /// MOVE and SMB SET_INFO rename are server-side (no download);
    /// SFTP rename and FTP RNFR/RNTO likewise.
    fn rename(&mut self, rel: &str, new_name: &str) -> Result<(), String> {
        if new_name.is_empty() || new_name.contains('/') || new_name.contains('\\') {
            return Err(i18n::tf(
                "net.rename_failed",
                &[("error", &i18n::t("net.rename_bad_name"))],
            ));
        }
        let parent = parent_remote(rel).unwrap_or_default();
        let dest = join_remote(&parent, new_name);
        let full_from = self.full(rel);
        let full_to = self.full(&dest);
        match &mut self.client {
            Client::Dav(dav) => dav
                .move_to(rel, &dest, false)
                .map_err(|e| i18n::tf("net.rename_failed", &[("error", &e.to_string())])),
            Client::Smb(smb) => smb
                .rename(
                    &full_from.replace('/', "\\"),
                    &full_to.replace('/', "\\"),
                    false,
                )
                .map_err(|e| i18n::tf("net.rename_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => sftp
                .rename(&full_from, &full_to)
                .map_err(|e| i18n::tf("net.rename_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => ftp
                .rename(&format!("/{}", full_from), &format!("/{}", full_to))
                .map_err(|e| i18n::tf("net.rename_failed", &[("error", &e.to_string())])),
            Client::Http { .. } => Err(i18n::t("net.http_read_only")),
        }
    }
}

impl RemoteTreeOps for RemoteSession {
    fn tree_list(&mut self, rel: &str) -> Result<Vec<RemoteEntry>, String> {
        self.list(rel).map_err(|e| e.message)
    }
    fn tree_download(&mut self, rel: &str) -> Result<Vec<u8>, String> {
        self.download(rel)
    }
    fn tree_upload(&mut self, rel: &str, data: &[u8]) -> Result<(), String> {
        self.upload(rel, data)
    }
    fn tree_mkdir(&mut self, rel: &str) -> Result<(), String> {
        self.mkdir(rel)
    }
    fn tree_delete(&mut self, rel: &str, is_dir: bool) -> Result<(), String> {
        // Single-item delete only; recursion lives in the walker
        // (and, for FTP, in core — the walker never drives FTP).
        let full = self.full(rel);
        match &mut self.client {
            Client::Dav(dav) => dav
                .delete(rel)
                .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Ftp(ftp) => if is_dir {
                ftp.remove_dir(&format!("/{}", full))
            } else {
                ftp.delete(&format!("/{}", full))
            }
            .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Smb(smb) => smb
                .delete_path(&full.replace('/', "\\"), is_dir)
                .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Sftp(sftp) => if is_dir {
                sftp.rmdir(&full)
            } else {
                sftp.remove(&full)
            }
            .map_err(|e| i18n::tf("net.delete_failed", &[("error", &e.to_string())])),
            Client::Http { .. } => Err(i18n::t("net.http_read_only")),
        }
    }
}

/// Why a connect attempt failed. `HostKeyUnknown` is the SFTP TOFU
/// case: the caller prompts the user and, on trust, stores the key
/// and retries.
pub(crate) enum ConnectError {
    Message(String),
    /// Server could not be reached (refused / timed out / no
    /// route): distinct from a refusal by the server itself.
    Unreachable(String),
    /// Server refused the credentials.
    AuthRefused(String),
    HostKeyUnknown {
        info: HostKeyInfo,
        host: String,
        port: u16,
        /// A different key is already stored for this host.
        mismatch: bool,
    },
}

impl ConnectError {
    pub(crate) fn message(&self) -> String {
        match self {
            ConnectError::Message(m) => m.clone(),
            ConnectError::Unreachable(m) => i18n::tf("net.unreachable", &[("error", m)]),
            ConnectError::AuthRefused(m) => i18n::tf("net.auth_refused", &[("error", m)]),
            ConnectError::HostKeyUnknown {
                info,
                host,
                port,
                mismatch,
            } => i18n::tf(
                if *mismatch {
                    "net.hostkey_changed"
                } else {
                    "net.hostkey_unknown"
                },
                &[
                    ("host", host),
                    ("port", &i18n::fmt_int(*port as i64)),
                    ("algorithm", &info.algorithm),
                    ("fingerprint", &info.fingerprint),
                ],
            ),
        }
    }
}

impl From<String> for ConnectError {
    fn from(m: String) -> Self {
        ConnectError::Message(m)
    }
}
impl From<&str> for ConnectError {
    fn from(m: &str) -> Self {
        ConnectError::Message(m.to_string())
    }
}

impl ConnectError {
    /// Classify a typed core error into the distinct connect
    /// outcomes; `message` is the already-formatted detail.
    fn classified(message: String, auth_refused: bool, unreachable: bool) -> Self {
        if auth_refused {
            ConnectError::AuthRefused(message)
        } else if unreachable {
            ConnectError::Unreachable(message)
        } else {
            ConnectError::Message(message)
        }
    }
    fn from_net(message: String, e: &NetError) -> Self {
        let (auth, unreachable) = classify_net(e);
        Self::classified(message, auth, unreachable)
    }
    fn from_smb(message: String, e: &crabby_core::smb::SmbError) -> Self {
        let (auth, unreachable) = classify_smb(e);
        Self::classified(message, auth, unreachable)
    }
    fn from_sftp(message: String, e: &SftpError) -> Self {
        let (auth, unreachable) = classify_sftp(e);
        Self::classified(message, auth, unreachable)
    }
    fn from_op(e: OpError) -> Self {
        Self::classified(e.message, e.auth_refused, e.unreachable)
    }
}

// ---- SSH known_hosts (TOFU store) -----------------------------------------
//
// Our own store lives in the config dir (OpenSSH known_hosts format);
// the user's ~/.ssh/known_hosts is also consulted read-only, so hosts
// already trusted by OpenSSH connect without a prompt. New trusts are
// only ever written to our store, never to ~/.ssh.

fn known_hosts_path() -> PathBuf {
    if let Some(p) = std::env::var_os("CRABBY_KNOWN_HOSTS_FILE") {
        return PathBuf::from(p);
    }
    settings::config_dir().join("known_hosts")
}

fn load_known_hosts_file(path: &std::path::Path) -> Vec<KnownHost> {
    std::fs::read_to_string(path)
        .map(|t| parse_known_hosts(&t))
        .unwrap_or_default()
}

fn load_known_hosts_ours() -> Vec<KnownHost> {
    load_known_hosts_file(&known_hosts_path())
}

fn load_known_hosts_system() -> Vec<KnownHost> {
    let Some(home) = crabby_core::entry::home_dir() else {
        return Vec::new();
    };
    let path = home.join(".ssh/known_hosts");
    if path == known_hosts_path() {
        return Vec::new();
    }
    load_known_hosts_file(&path)
}

/// Persist a trusted host key in our store. With `replace`, existing
/// lines for the same host:port are dropped first (other lines are
/// preserved verbatim).
fn store_host_key(host: &str, port: u16, info: &HostKeyInfo, replace: bool) -> std::io::Result<()> {
    let path = known_hosts_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        if replace {
            let parsed = parse_known_hosts(line);
            if parsed
                .iter()
                .any(|k| k.port == port && k.host.eq_ignore_ascii_case(host))
            {
                continue;
            }
        }
        if !line.trim().is_empty() {
            lines.push(line.to_string());
        }
    }
    lines.push(format_known_host_line(host, port, info));
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(&path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Load the user's unencrypted Ed25519 key for SFTP publickey auth.
fn load_ed25519_auth() -> Result<SftpAuth, ConnectError> {
    let Some(home) = crabby_core::entry::home_dir() else {
        return Err(i18n::t("net.enter_password_no_home").into());
    };
    let path = home.join(".ssh/id_ed25519");
    let text = std::fs::read_to_string(&path)
        .map_err(|_| ConnectError::from(i18n::t("net.enter_password_or_key")))?;
    let seed = parse_ed25519_private_key(&text)
        .map_err(|e| ConnectError::Message(format!("~/.ssh/id_ed25519: {e}")))?;
    Ok(SftpAuth::PublicKeyEd25519(seed))
}

/// Connect (blocking) and list the root. `password` is used in memory
/// only and never persisted.
/// One-line SMB security summary for the status bar, e.g.
/// "SMB 3.1.1 · signed (AES-128-CMAC) · encrypted (AES-128-GCM)".
fn smb_security_summary(
    dialect: u16,
    signing_active: bool,
    signing_algorithm: Option<crabby_core::SmbSigningAlgorithm>,
    encryption_active: bool,
    cipher: Option<crabby_core::SmbCipher>,
) -> String {
    let mut parts = vec![format!("SMB {}", smb::dialect::name(dialect))];
    if encryption_active {
        parts.push(i18n::tf(
            "net.smb_encrypted",
            &[("cipher", cipher.map(|c| c.name()).unwrap_or("SMB 3.x"))],
        ));
    } else if signing_active {
        parts.push(i18n::tf(
            "net.smb_signed",
            &[(
                "algorithm",
                &signing_algorithm
                    .map(|a| a.name().to_string())
                    .unwrap_or_else(|| i18n::t("net.smb_signing_word")),
            )],
        ));
    } else {
        parts.push(i18n::t("net.smb_unsigned"));
    }
    parts.join(" · ")
}

fn connect(
    conn: &SavedConnection,
    password: &str,
    smb_options: SmbOptions,
) -> Result<RemoteSession, ConnectError> {
    let url = normalize_url(conn.protocol, &conn.url);
    let parsed =
        Url::parse(&url).map_err(|e| i18n::tf("net.bad_url", &[("error", &e.to_string())]))?;
    let username = if conn.username.is_empty() {
        parsed.username.clone().unwrap_or_default()
    } else {
        conn.username.clone()
    };
    let (client, root_prefix) = match conn.protocol {
        Protocol::WebDav => {
            // Embed credentials in the base URL for Basic auth; the
            // DavClient is in-memory only.
            let mut base = url.clone();
            if !username.is_empty() {
                let (clean, _) = strip_url_credentials(&url);
                if let Some((scheme, rest)) = clean.split_once("://") {
                    base = format!(
                        "{scheme}://{}:{}@{rest}",
                        percent_encode(&username),
                        percent_encode(password)
                    );
                }
            }
            let dav = DavClient::new(&base)
                .map_err(|e| i18n::tf("net.bad_webdav_url", &[("error", &e.to_string())]))?;
            (Client::Dav(dav), String::new())
        }
        Protocol::Http => {
            let mut base = parsed.clone();
            if !username.is_empty() {
                base.username = Some(username.clone());
                base.password = Some(password.to_string());
            }
            (
                Client::Http {
                    client: HttpClient::default(),
                    base,
                },
                String::new(),
            )
        }
        Protocol::Ftp => {
            let mut ftp = FtpClient::connect(&parsed.host, parsed.port).map_err(|e| {
                ConnectError::from_net(
                    i18n::tf(
                        "net.connect_failed",
                        &[("protocol", "FTP"), ("error", &e.to_string())],
                    ),
                    &e,
                )
            })?;
            let user = if username.is_empty() {
                "anonymous".to_string()
            } else {
                username.clone()
            };
            let pass = if password.is_empty() && username.is_empty() {
                "anonymous@crabbyfiles"
            } else {
                password
            };
            ftp.login(&user, pass).map_err(|e| {
                ConnectError::from_net(
                    i18n::tf(
                        "net.login_failed",
                        &[("protocol", "FTP"), ("error", &e.to_string())],
                    ),
                    &e,
                )
            })?;
            (Client::Ftp(ftp), parsed.path.trim_matches('/').to_string())
        }
        Protocol::Smb => {
            // smb://host/share[/sub/path]
            let mut segments = parsed.path.trim_matches('/').splitn(2, '/');
            let share = segments.next().unwrap_or("");
            if share.is_empty() {
                return Err(i18n::t("net.smb_needs_share").into());
            }
            let sub = segments.next().unwrap_or("").to_string();
            let port = if url.contains(&format!(":{}", parsed.port)) && parsed.port != 80 {
                parsed.port
            } else {
                445
            };
            let mut smb = SmbClient::connect_with_options(&parsed.host, port, smb_options)
                .map_err(|e| {
                    ConnectError::from_smb(
                        i18n::tf(
                            "net.connect_failed",
                            &[("protocol", "SMB"), ("error", &e.to_string())],
                        ),
                        &e,
                    )
                })?;
            smb.negotiate().map_err(|e| {
                ConnectError::from_smb(
                    i18n::tf("net.smb_negotiate_failed", &[("error", &e.to_string())]),
                    &e,
                )
            })?;
            let (domain, user) = match username.split_once('\\') {
                Some((d, u)) => (d.to_string(), u.to_string()),
                None => (String::new(), username.clone()),
            };
            smb.session_setup(&NtlmCredentials {
                user,
                domain,
                password: password.to_string(),
                workstation: "CRABBY".to_string(),
            })
            .map_err(|e| {
                ConnectError::from_smb(
                    i18n::tf(
                        "net.login_failed",
                        &[("protocol", "SMB"), ("error", &e.to_string())],
                    ),
                    &e,
                )
            })?;
            smb.tree_connect(&format!("\\\\{}\\{}", parsed.host, share))
                .map_err(|e| {
                    ConnectError::from_smb(
                        i18n::tf("net.smb_share_failed", &[("error", &e.to_string())]),
                        &e,
                    )
                })?;
            (Client::Smb(Box::new(smb)), sub)
        }
        Protocol::Sftp => {
            if username.is_empty() {
                return Err(i18n::t("net.sftp_needs_user").into());
            }
            // Password if typed; otherwise ~/.ssh/id_ed25519.
            let auth = if password.is_empty() {
                load_ed25519_auth()?
            } else {
                SftpAuth::Password(password.to_string())
            };
            let known_ours = load_known_hosts_ours();
            let known_system = load_known_hosts_system();
            // Prefer the host-key type already stored for this host,
            // so the server presents that key rather than another
            // type it also has.
            let preferred: Vec<String> = known_ours
                .iter()
                .chain(known_system.iter())
                .filter(|k| k.port == parsed.port && k.host.eq_ignore_ascii_case(&parsed.host))
                .map(|k| k.algorithm.clone())
                .collect();
            let options = SftpOptions {
                preferred_host_key_algorithms: preferred,
                ..SftpOptions::default()
            };
            let verdict = RefCell::new(HostKeyAssessment::Unknown);
            let host = parsed.host.clone();
            let port = parsed.port;
            let mut client =
                SftpClient::connect(&host, port, &username, &auth, &options, &mut |info| {
                    let ours = assess_known_host(&known_ours, &host, port, info);
                    let assessment = if ours != HostKeyAssessment::Unknown {
                        ours
                    } else {
                        assess_known_host(&known_system, &host, port, info)
                    };
                    *verdict.borrow_mut() = assessment;
                    assessment == HostKeyAssessment::Known
                })
                .map_err(|e| match e {
                    SftpError::HostKeyRejected(info) => ConnectError::HostKeyUnknown {
                        info: *info,
                        host: host.clone(),
                        port,
                        mismatch: *verdict.borrow() == HostKeyAssessment::Mismatch,
                    },
                    other => ConnectError::from_sftp(
                        i18n::tf(
                            "net.connect_failed",
                            &[("protocol", "SFTP"), ("error", &other.to_string())],
                        ),
                        &other,
                    ),
                })?;
            // Root: URL path is absolute, /~/ is home-relative, and
            // an empty path is the login home directory.
            let raw_path = percent_decode(&parsed.path);
            let home = |client: &mut SftpClient| {
                client.canonicalize(".").unwrap_or_else(|_| ".".to_string())
            };
            let root_prefix = if raw_path.is_empty() || raw_path == "/" || raw_path == "/~" {
                home(&mut client)
            } else if let Some(rest) = raw_path.strip_prefix("/~/") {
                let home = home(&mut client);
                let joined = join_remote(&home, rest);
                if home.starts_with('/') {
                    format!("/{joined}")
                } else {
                    joined
                }
            } else {
                raw_path.trim_end_matches('/').to_string()
            };
            (Client::Sftp(Box::new(client)), root_prefix)
        }
    };
    let security = match &client {
        Client::Smb(smb) => smb_security_summary(
            smb.server.as_ref().map(|s| s.dialect).unwrap_or(0),
            smb.signing_active(),
            smb.signing_algorithm(),
            smb.encryption_active(),
            smb.cipher(),
        ),
        _ => String::new(),
    };
    let (display_url, _) = strip_url_credentials(&url);
    let mut session = RemoteSession {
        name: conn.name.clone(),
        protocol: conn.protocol,
        url: display_url,
        dir: String::new(),
        entries: Vec::new(),
        selected: None,
        scroll: 0.0,
        status: String::new(),
        client,
        rename: None,
        root_prefix,
    };
    let entries = session.list("").map_err(ConnectError::from_op)?;
    session.status = if security.is_empty() {
        String::new()
    } else {
        i18n::tf(
            "net.items_security",
            &[
                ("count", &i18n::fmt_int(entries.len() as i64)),
                ("security", &security),
            ],
        )
    };
    session.entries = entries;
    Ok(session)
}

// ---- worker jobs -----------------------------------------------------------
//
// Connect and every session operation run on a named worker
// thread (`crabby-network`) behind a modal progress dialog,
// using the shared `JobWorker` machinery. The live session
// moves to the worker and back in the outcome (a listing
// snapshot keeps the folder visible behind the dialog); a
// connect's password moves with the job and returns only on
// success or for the host-key prompt — on failure/cancel the
// worker scrubs it. Typed outcomes keep unreachable,
// auth-refused, host-key, cancelled, and plain failures
// distinct; nothing is reported as success that did not happen.

/// Listing snapshot shown behind the job dialog while the live
/// session is on the worker.
pub(crate) struct RemoteListingSnapshot {
    pub name: String,
    pub protocol: Protocol,
    pub url: String,
    pub dir: String,
    pub entries: Vec<RemoteEntry>,
    pub selected: Option<usize>,
    pub scroll: f32,
    pub status: String,
}

impl RemoteListingSnapshot {
    pub(crate) fn of(session: &RemoteSession) -> Self {
        RemoteListingSnapshot {
            name: session.name.clone(),
            protocol: session.protocol,
            url: session.url.clone(),
            dir: session.dir.clone(),
            entries: session.entries.clone(),
            selected: session.selected,
            scroll: session.scroll,
            status: session.status.clone(),
        }
    }
}

/// Read-only view of the network listing (live session, or the
/// snapshot behind a running job) for header/status/drawing.
pub(crate) struct NetworkView<'a> {
    pub name: &'a str,
    pub protocol: Protocol,
    pub url: &'a str,
    pub dir: &'a str,
    pub entries: &'a [RemoteEntry],
    pub selected: Option<usize>,
    pub scroll: f32,
    pub status: &'a str,
    pub rename: Option<&'a TextField>,
}

/// The modal progress dialog for a running network job.
pub(crate) struct NetworkJobDlg {
    pub title: String,
    pub detail: String,
    pub hint: String,
    pub worker: JobWorker<NetworkOutcome>,
    pub unit: ProgressUnit,
    pub snapshot: Option<RemoteListingSnapshot>,
    /// The user navigated away mid-job: the outcome's session
    /// is dropped (disconnected) instead of reappearing.
    pub abandoned: bool,
}

/// Worker result, applied on the UI thread by
/// `poll_network_job`.
pub(crate) enum NetworkOutcome {
    Connected {
        conn: SavedConnection,
        password: String,
        save: bool,
        remember_password: bool,
        session: RemoteSession,
    },
    HostKey {
        conn: SavedConnection,
        password: String,
        save: bool,
        from_dialog: bool,
        host: String,
        port: u16,
        info: HostKeyInfo,
        mismatch: bool,
    },
    ConnectFailed {
        conn: SavedConnection,
        message: String,
        from_dialog: bool,
    },
    ConnectCancelled {
        from_dialog: bool,
    },
    /// Session operation finished; `status` becomes the session
    /// status and `open_path` (downloaded temp copy) is handed
    /// to the OS handler.
    Session {
        session: RemoteSession,
        status: String,
        open_path: Option<PathBuf>,
    },
    /// The worker died with the session (panic/disconnect):
    /// the connection is gone and is reported as such.
    SessionLost {
        message: String,
    },
}

fn scrub_string(password: String) {
    let mut bytes = password.into_bytes();
    crabby_core::password_prompt::scrub_password(&mut bytes);
}

/// Connect on the worker. Cancellation is checked before the
/// attempt and after it: a cancel requested while the server
/// was answering drops the fresh session and scrubs the
/// password instead of connecting.
fn run_connect_job(
    conn: SavedConnection,
    password: String,
    save: bool,
    from_dialog: bool,
    remember_password: bool,
    smb_options: SmbOptions,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> NetworkOutcome {
    if !progress(0, 0) {
        scrub_string(password);
        return NetworkOutcome::ConnectCancelled { from_dialog };
    }
    let result = connect(&conn, &password, smb_options);
    if !progress(0, 0) {
        scrub_string(password);
        return NetworkOutcome::ConnectCancelled { from_dialog };
    }
    match result {
        Ok(session) => NetworkOutcome::Connected {
            conn,
            password,
            save,
            remember_password,
            session,
        },
        Err(ConnectError::HostKeyUnknown {
            info,
            host,
            port,
            mismatch,
        }) => NetworkOutcome::HostKey {
            conn,
            password,
            save,
            from_dialog,
            host,
            port,
            info,
            mismatch,
        },
        Err(e) => {
            scrub_string(password);
            NetworkOutcome::ConnectFailed {
                conn,
                message: e.message(),
                from_dialog,
            }
        }
    }
}

/// One session operation, fully owned for the worker thread.
enum SessionOp {
    Browse {
        dir: String,
    },
    OpenFile {
        rel: String,
        name: String,
        size: u64,
    },
    Download {
        rel: String,
        name: String,
        is_dir: bool,
        size: u64,
        dest: PathBuf,
    },
    Upload {
        paths: Vec<PathBuf>,
    },
    Delete {
        rel: String,
        name: String,
        is_dir: bool,
        is_symlink: bool,
    },
    Rename {
        rel: String,
        new_name: String,
    },
    NewFolder {
        name: String,
    },
}

impl SessionOp {
    /// Progress-dialog hint. Mutating single actions
    /// (delete/rename/new folder, and uploads already sent)
    /// cannot be "discarded" by cancelling after the server
    /// acted: the hint must say the completed action stands
    /// and is reported done. Only listings/downloads discard
    /// their result on cancel.
    fn hint(&self) -> String {
        match self {
            SessionOp::Delete { .. }
            | SessionOp::Rename { .. }
            | SessionOp::NewFolder { .. }
            | SessionOp::Upload { .. } => i18n::t("net.job_hint_action"),
            _ => i18n::t("net.job_hint"),
        }
    }

    fn unit(&self) -> ProgressUnit {
        match self {
            SessionOp::OpenFile { .. } => ProgressUnit::Bytes,
            SessionOp::Download { is_dir: false, .. } => ProgressUnit::Bytes,
            _ => ProgressUnit::Files,
        }
    }

    /// Run the operation (worker thread) and return the session
    /// with its new status. Cancellation lands between items
    /// on tree walks; a single listing/transfer checks before
    /// and after, discarding a cancelled download's bytes and
    /// never claiming a completed upload did not happen.
    fn run(
        self,
        mut session: RemoteSession,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> NetworkOutcome {
        let mut open_path = None;
        let status = match self {
            SessionOp::Browse { dir } => {
                if !progress(0, 0) {
                    i18n::t("net.cancelled")
                } else {
                    match session.list(&dir) {
                        Ok(entries) => {
                            if progress(0, 0) {
                                session.dir = dir;
                                session.entries = entries;
                                session.selected = None;
                                session.scroll = 0.0;
                                String::new()
                            } else {
                                i18n::t("net.cancelled")
                            }
                        }
                        Err(e) => e.message,
                    }
                }
            }
            SessionOp::OpenFile { rel, name, size } => {
                if !progress(0, size) {
                    i18n::t("net.cancelled")
                } else {
                    match session.download(&rel) {
                        Ok(bytes) => {
                            if !progress(size, size) {
                                i18n::t("net.cancelled")
                            } else {
                                let dir = std::env::temp_dir().join("crabbyfiles-network");
                                let _ = std::fs::create_dir_all(&dir);
                                let path = dir.join(&name);
                                match std::fs::write(&path, &bytes) {
                                    Ok(()) => {
                                        open_path = Some(path);
                                        i18n::tf(
                                            "net.downloaded_opening",
                                            &[
                                                ("name", &name),
                                                ("size", &i18n::fmt_size(bytes.len() as u64)),
                                            ],
                                        )
                                    }
                                    Err(e) => {
                                        i18n::tf("common.save_failed", &[("error", &e.to_string())])
                                    }
                                }
                            }
                        }
                        Err(e) => e,
                    }
                }
            }
            SessionOp::Download {
                rel,
                name,
                is_dir,
                size,
                dest,
            } => {
                if is_dir {
                    match session.download_dir(&rel, &dest, progress) {
                        Ok(report) => {
                            let count = report.files_downloaded
                                + report.dirs_created
                                + report.dirs_existing;
                            if report.cancelled {
                                i18n::tf(
                                    "net.download_cancelled",
                                    &[
                                        ("count", &i18n::fmt_int(count as i64)),
                                        ("path", &dest.display().to_string()),
                                    ],
                                )
                            } else if report.errors.is_empty() {
                                i18n::tf(
                                    "net.downloaded_to",
                                    &[("name", &name), ("path", &dest.display().to_string())],
                                )
                            } else {
                                i18n::tf(
                                    "net.downloaded_errors",
                                    &[
                                        ("count", &i18n::fmt_int(count as i64)),
                                        ("errors", &report.errors.join("; ")),
                                    ],
                                )
                            }
                        }
                        Err(e) => e,
                    }
                } else if !progress(0, size) {
                    i18n::t("net.cancelled")
                } else {
                    match session.download(&rel) {
                        Ok(bytes) => {
                            if !progress(size, size) {
                                i18n::t("net.cancelled")
                            } else {
                                match std::fs::write(&dest, &bytes) {
                                    Ok(()) => i18n::tf(
                                        "net.downloaded_to",
                                        &[("name", &name), ("path", &dest.display().to_string())],
                                    ),
                                    Err(e) => {
                                        i18n::tf("common.save_failed", &[("error", &e.to_string())])
                                    }
                                }
                            }
                        }
                        Err(e) => e,
                    }
                }
            }
            SessionOp::Upload { paths } => {
                let mut done = 0usize;
                let mut errors = Vec::new();
                let mut cancelled = false;
                for src in &paths {
                    if !progress(done as u64, 0) {
                        cancelled = true;
                        break;
                    }
                    let Some(name) = src.file_name().map(|n| n.to_string_lossy().into_owned())
                    else {
                        continue;
                    };
                    if src.is_dir() {
                        let rel = join_remote(&session.dir, &name);
                        let base = done;
                        let mut walk_progress = |n: u64, _total: u64| progress(base as u64 + n, 0);
                        match session.upload_dir(&rel, src, &mut walk_progress) {
                            Ok(report) => {
                                done += report.files_uploaded
                                    + report.dirs_created
                                    + report.dirs_existing;
                                errors.extend(report.errors);
                                if report.cancelled {
                                    cancelled = true;
                                    break;
                                }
                            }
                            Err(e) => errors.push(e),
                        }
                        continue;
                    }
                    match std::fs::read(src) {
                        Ok(bytes) => {
                            let rel = join_remote(&session.dir, &name);
                            match session.upload(&rel, &bytes) {
                                Ok(()) => done += 1,
                                Err(e) => errors.push(e),
                            }
                        }
                        Err(e) => errors.push(format!("{name}: {e}")),
                    }
                }
                session.refresh();
                if cancelled {
                    i18n::tf(
                        "net.upload_cancelled",
                        &[("count", &i18n::fmt_int(done as i64))],
                    )
                } else if errors.is_empty() {
                    i18n::tf("net.uploaded", &[("count", &i18n::fmt_int(done as i64))])
                } else {
                    i18n::tf(
                        "net.uploaded_errors",
                        &[
                            ("count", &i18n::fmt_int(done as i64)),
                            ("errors", &errors.join("; ")),
                        ],
                    )
                }
            }
            SessionOp::Delete {
                rel,
                name,
                is_dir,
                is_symlink,
            } => {
                if !progress(0, 0) {
                    i18n::t("net.cancelled")
                } else {
                    match session.delete(&rel, is_dir, is_symlink, progress) {
                        Ok(DeleteOutcome::Cancelled { deleted }) => {
                            session.refresh();
                            i18n::tf(
                                "net.delete_cancelled",
                                &[("count", &i18n::fmt_int(deleted as i64))],
                            )
                        }
                        Ok(DeleteOutcome::Done(detail)) => {
                            session.refresh();
                            if detail.is_empty() {
                                i18n::tf("net.deleted", &[("name", &name)])
                            } else {
                                detail
                            }
                        }
                        Err(e) => e,
                    }
                }
            }
            SessionOp::Rename { rel, new_name } => {
                if !progress(0, 0) {
                    i18n::t("net.cancelled")
                } else {
                    match session.rename(&rel, &new_name) {
                        Ok(()) => {
                            session.refresh();
                            session.selected =
                                session.entries.iter().position(|e| e.name == new_name);
                            i18n::tf("net.renamed", &[("name", &new_name)])
                        }
                        Err(e) => e,
                    }
                }
            }
            SessionOp::NewFolder { name } => {
                if !progress(0, 0) {
                    i18n::t("net.cancelled")
                } else {
                    let rel = join_remote(&session.dir, &name);
                    match session.mkdir(&rel) {
                        Ok(()) => {
                            session.refresh();
                            i18n::tf("net.created", &[("name", &name)])
                        }
                        Err(e) => e,
                    }
                }
            }
        };
        NetworkOutcome::Session {
            session,
            status,
            open_path,
        }
    }
}

// ---- app state + dialog ----------------------------------------------------

pub(crate) struct ConnectDlg {
    pub protocol: Protocol,
    pub url: TextField,
    pub username: TextField,
    pub password: TextField,
    /// 0 = url, 1 = username, 2 = password
    pub focus: usize,
    pub save: bool,
    pub error: String,
}

/// An SFTP connection paused for the host-key trust prompt. The
/// password is held in memory only, like everywhere else.
pub(crate) struct PendingHostKey {
    pub conn: SavedConnection,
    pub password: String,
    pub save: bool,
    pub host: String,
    pub port: u16,
    pub info: HostKeyInfo,
    pub mismatch: bool,
}

pub(crate) struct NetworkState {
    pub saved: Vec<SavedConnection>,
    /// Passwords remembered for this run only — never persisted.
    pub session_passwords: HashMap<String, String>,
    pub session: Option<RemoteSession>,
    pub dialog: Option<ConnectDlg>,
    pub pending_host_key: Option<PendingHostKey>,
    /// Modal progress dialog while a network worker runs.
    /// While set, it owns keyboard/clicks/text (Esc or Cancel
    /// requests cancellation; nothing else reaches the listing,
    /// the connect dialog, or another network operation).
    pub job: Option<NetworkJobDlg>,
    /// Remote delete waiting on its confirmation dialog
    /// (permanent, no trash — always confirmed).
    pub confirm_delete: Option<PendingRemoteDelete>,
}

/// A remote delete the user has not confirmed yet.
pub(crate) struct PendingRemoteDelete {
    pub rel: String,
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
}

impl NetworkState {
    pub(crate) fn load() -> Self {
        NetworkState {
            saved: load_saved(),
            session_passwords: HashMap::new(),
            session: None,
            dialog: None,
            pending_host_key: None,
            job: None,
            confirm_delete: None,
        }
    }
}

impl App {
    pub(crate) fn open_network_dialog(&mut self, preset: Option<&SavedConnection>) {
        if self.network.job.is_some() {
            self.tab().status = i18n::t("net.already_running");
            return;
        }
        let (protocol, url, username) = match preset {
            Some(c) => (c.protocol, c.url.clone(), c.username.clone()),
            None => {
                let url = std::env::var("CRABBY_NETWORK_URL").unwrap_or_default();
                (
                    protocol_from_url(&url).unwrap_or(Protocol::WebDav),
                    url,
                    String::new(),
                )
            }
        };
        let mut url_field = TextField::new(ui::WidgetId(40), &i18n::t("common.server_address"));
        url_field.set_text(url);
        let mut user_field = TextField::new(ui::WidgetId(41), &i18n::t("net.username_optional_ph"));
        user_field.set_text(username);
        self.network.dialog = Some(ConnectDlg {
            protocol,
            url: url_field,
            username: user_field,
            password: TextField::new(ui::WidgetId(42), &i18n::t("net.password_session_ph")),
            focus: if preset.is_some() { 2 } else { 0 },
            save: true,
            error: String::new(),
        });
        self.focus = Focus::None;
    }

    fn network_connect_from_dialog(&mut self) {
        let Some(dlg) = &self.network.dialog else {
            return;
        };
        let raw_url = dlg.url.text().trim().to_string();
        if raw_url.is_empty() {
            if let Some(d) = &mut self.network.dialog {
                d.error = i18n::t("net.enter_address");
            }
            return;
        }
        let protocol = protocol_from_url(&raw_url).unwrap_or(dlg.protocol);
        let (clean_url, url_user) = strip_url_credentials(&normalize_url(protocol, &raw_url));
        let username = {
            let typed = dlg.username.text().trim().to_string();
            if typed.is_empty() {
                url_user.unwrap_or_default()
            } else {
                typed
            }
        };
        let password = dlg.password.text().to_string();
        let save = dlg.save;
        let host = Url::parse(&clean_url)
            .map(|u| u.host)
            .unwrap_or_else(|_| clean_url.clone());
        let conn = SavedConnection {
            name: format!("{} ({})", host, protocol.label()),
            protocol,
            url: clean_url,
            username,
        };
        if let Some(d) = &mut self.network.dialog {
            d.error = String::new();
        }
        self.start_network_connect(conn, password, save, true, true);
    }

    fn network_connected(
        &mut self,
        conn: SavedConnection,
        password: String,
        save: bool,
        remember_password: bool,
        session: RemoteSession,
    ) {
        if remember_password {
            self.network.session_passwords.insert(conn.key(), password);
        } else {
            scrub_string(password);
        }
        if save && !self.network.saved.iter().any(|c| c.key() == conn.key()) {
            self.network.saved.push(conn);
            store_saved(&self.network.saved);
        }
        self.tab().status = i18n::tf("common.connected_to", &[("url", &session.url)]);
        self.archive.session = None;
        self.network.session = Some(session);
        self.network.dialog = None;
        self.network.pending_host_key = None;
        self.dual = false;
    }

    /// User trusted the presented host key: store it (replacing a
    /// changed key only on this explicit action) and reconnect.
    fn network_trust_host_key(&mut self) {
        let Some(pending) = self.network.pending_host_key.take() else {
            return;
        };
        if let Err(e) = store_host_key(&pending.host, pending.port, &pending.info, pending.mismatch)
        {
            if let Some(d) = &mut self.network.dialog {
                d.error = i18n::tf("net.save_hostkey_failed", &[("error", &e.to_string())]);
            }
            return;
        }
        let from_dialog = self.network.dialog.is_some();
        self.start_network_connect(
            pending.conn,
            pending.password,
            pending.save,
            from_dialog,
            true,
        );
    }

    fn network_reject_host_key(&mut self) {
        self.network.pending_host_key = None;
        if let Some(d) = &mut self.network.dialog {
            d.error = i18n::t("net.hostkey_not_trusted");
        }
    }

    /// Clicking a saved connection: reconnect directly if we still hold
    /// its password for this session, else open the dialog for it.
    pub(crate) fn network_open_saved(&mut self, idx: usize) {
        if self.network.job.is_some() {
            self.tab().status = i18n::t("net.already_running");
            return;
        }
        let Some(conn) = self.network.saved.get(idx).cloned() else {
            return;
        };
        if let Some(password) = self.network.session_passwords.get(&conn.key()).cloned() {
            self.start_network_connect(conn, password, true, false, true);
            return;
        }
        self.open_network_dialog(Some(&conn));
    }

    /// Debug hook (CRABBY_NETWORK_CONNECT): connect with no credentials,
    /// protocol from CRABBY_NETWORK_PROTOCOL or the URL scheme.
    pub(crate) fn network_connect_url(&mut self, raw: &str) {
        let protocol = std::env::var("CRABBY_NETWORK_PROTOCOL")
            .ok()
            .and_then(|v| Protocol::from_id(&v.to_ascii_lowercase()))
            .or_else(|| protocol_from_url(raw))
            .unwrap_or(Protocol::Http);
        let (url, user) = strip_url_credentials(&normalize_url(protocol, raw));
        let conn = SavedConnection {
            name: format!(
                "{} ({})",
                Url::parse(&url).map(|u| u.host).unwrap_or_default(),
                protocol.label()
            ),
            protocol,
            url,
            username: user.unwrap_or_default(),
        };
        // Debug hook only: password from the environment so SFTP
        // screenshots/tests can connect without typing. Never saved.
        let password = std::env::var("CRABBY_NETWORK_PASSWORD").unwrap_or_default();
        self.start_network_connect(conn, password, false, false, false);
    }

    pub(crate) fn network_disconnect(&mut self) {
        if let Some(s) = self.network.session.take() {
            self.tab().status = i18n::tf("common.disconnected_from", &[("url", &s.url)]);
        }
    }

    /// Listing view for header/status/drawing: the live
    /// session, or the snapshot behind a running job.
    pub(crate) fn network_view(&self) -> Option<NetworkView<'_>> {
        if let Some(s) = &self.network.session {
            return Some(NetworkView {
                name: &s.name,
                protocol: s.protocol,
                url: &s.url,
                dir: &s.dir,
                entries: &s.entries,
                selected: s.selected,
                scroll: s.scroll,
                status: &s.status,
                rename: s.rename.as_ref(),
            });
        }
        let dlg = self.network.job.as_ref().filter(|d| !d.abandoned)?;
        let s = dlg.snapshot.as_ref()?;
        Some(NetworkView {
            name: &s.name,
            protocol: s.protocol,
            url: &s.url,
            dir: &s.dir,
            entries: &s.entries,
            selected: s.selected,
            scroll: s.scroll,
            status: &s.status,
            rename: None,
        })
    }

    pub(crate) fn network_listing_active(&self) -> bool {
        self.network_view().is_some()
    }

    /// Start a connect job. The dialog (when `from_dialog`)
    /// stays open behind the progress dialog so a failure or
    /// host-key prompt returns to it.
    fn start_network_connect(
        &mut self,
        conn: SavedConnection,
        password: String,
        save: bool,
        from_dialog: bool,
        remember_password: bool,
    ) {
        if self.network.job.is_some() {
            scrub_string(password);
            self.tab().status = i18n::t("net.already_running");
            return;
        }
        if self.archive.job.is_some() {
            scrub_string(password);
            self.tab().status = i18n::t("archive.already_running");
            return;
        }
        let detail = conn.url.clone();
        let smb_options = self.settings.smb_options();
        let spawned = spawn_job(
            "crabby-network",
            move |progress| {
                run_connect_job(
                    conn,
                    password,
                    save,
                    from_dialog,
                    remember_password,
                    smb_options,
                    progress,
                )
            },
            move || NetworkOutcome::ConnectFailed {
                conn: SavedConnection {
                    name: String::new(),
                    protocol: Protocol::Http,
                    url: String::new(),
                    username: String::new(),
                },
                message: i18n::t("tools.worker_failed"),
                from_dialog,
            },
        );
        match spawned {
            Ok(worker) => {
                self.menu = None;
                self.network.job = Some(NetworkJobDlg {
                    title: i18n::t("net.connecting_title"),
                    detail,
                    hint: i18n::t("net.connect_hint"),
                    worker,
                    unit: ProgressUnit::Files,
                    snapshot: None,
                    abandoned: false,
                });
            }
            Err(e) => {
                self.tab().status = i18n::tf("tools.failed", &[("error", &e.to_string())]);
            }
        }
    }

    /// Start a session operation job: the live session moves to
    /// the worker, a snapshot keeps the listing visible.
    fn start_network_session_op(&mut self, title: String, detail: String, op: SessionOp) {
        if self.network.job.is_some() {
            self.tab().status = i18n::t("net.already_running");
            return;
        }
        let Some(session) = self.network.session.take() else {
            return;
        };
        let snapshot = RemoteListingSnapshot::of(&session);
        let unit = op.unit();
        let hint = op.hint();
        let spawned = spawn_job(
            "crabby-network",
            move |progress| op.run(session, progress),
            || NetworkOutcome::SessionLost {
                message: i18n::t("tools.worker_failed"),
            },
        );
        match spawned {
            Ok(worker) => {
                self.menu = None;
                self.network.job = Some(NetworkJobDlg {
                    title,
                    detail,
                    hint,
                    worker,
                    unit,
                    snapshot: Some(snapshot),
                    abandoned: false,
                });
            }
            Err(e) => {
                // Session was moved into the failed spawn; it is
                // lost. Report honestly instead of pretending the
                // connection survived.
                self.tab().status = i18n::tf("tools.failed", &[("error", &e.to_string())]);
            }
        }
    }

    /// Request cancellation of the running network job
    /// (Esc / Cancel button).
    pub(crate) fn cancel_network_job(&mut self) {
        if let Some(dlg) = &mut self.network.job {
            dlg.worker.request_cancel();
        }
    }

    /// UI-tick entry point (beside `poll_archive_job`): drain
    /// worker progress and apply the outcome when it finishes.
    pub(crate) fn poll_network_job(&mut self) -> bool {
        let Some(dlg) = &mut self.network.job else {
            return false;
        };
        let outcome = match dlg.worker.poll() {
            JobPoll::Running { redraw } => return redraw,
            JobPoll::Done(outcome) => outcome,
            JobPoll::Disconnected => NetworkOutcome::SessionLost {
                message: i18n::t("tools.worker_failed"),
            },
        };
        let dlg = self.network.job.take().expect("job present");
        self.apply_network_outcome(dlg, outcome);
        true
    }

    fn apply_network_outcome(&mut self, dlg: NetworkJobDlg, outcome: NetworkOutcome) {
        match outcome {
            NetworkOutcome::Connected {
                conn,
                password,
                save,
                remember_password,
                session,
                ..
            } => {
                if dlg.abandoned {
                    scrub_string(password);
                    self.tab().status =
                        i18n::tf("common.disconnected_from", &[("url", &session.url)]);
                    return;
                }
                self.network_connected(conn, password, save, remember_password, session);
            }
            NetworkOutcome::HostKey {
                conn,
                password,
                save,
                from_dialog,
                host,
                port,
                info,
                mismatch,
            } => {
                if dlg.abandoned {
                    scrub_string(password);
                    return;
                }
                if !from_dialog {
                    self.open_network_dialog(Some(&conn));
                } else if let Some(d) = &mut self.network.dialog {
                    d.error = String::new();
                }
                self.network.pending_host_key = Some(PendingHostKey {
                    conn,
                    password,
                    save,
                    host,
                    port,
                    info,
                    mismatch,
                });
            }
            NetworkOutcome::ConnectFailed {
                conn,
                message,
                from_dialog,
            } => {
                if from_dialog {
                    if let Some(d) = &mut self.network.dialog {
                        d.error = message;
                    } else {
                        self.tab().status = message;
                    }
                } else {
                    self.tab().status = message;
                    if !conn.url.is_empty() {
                        self.open_network_dialog(Some(&conn));
                    }
                }
            }
            NetworkOutcome::ConnectCancelled { from_dialog } => {
                let message = i18n::t("net.connect_cancelled");
                if from_dialog {
                    if let Some(d) = &mut self.network.dialog {
                        d.error = message;
                    } else {
                        self.tab().status = message;
                    }
                } else {
                    self.tab().status = message;
                }
            }
            NetworkOutcome::Session {
                mut session,
                status,
                open_path,
            } => {
                if dlg.abandoned {
                    self.tab().status =
                        i18n::tf("common.disconnected_from", &[("url", &session.url)]);
                    return;
                }
                session.status = status;
                self.network.session = Some(session);
                if let Some(path) = open_path {
                    let _ = platform::shell::open_path(&path);
                }
            }
            NetworkOutcome::SessionLost { message } => {
                self.network.session = None;
                self.tab().status = message;
            }
        }
    }

    /// Block until the running network job lands (render
    /// scenes and debug hooks only).
    pub(crate) fn wait_network_job(&mut self) {
        let started = Instant::now();
        while self.network.job.is_some() && started.elapsed() < Duration::from_secs(15) {
            self.poll_network_job();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Modal job keyboard: Esc cancels; everything else is
    /// swallowed so keys never reach the listing underneath.
    pub(crate) fn network_job_key(&mut self, key: Key) -> bool {
        if self.network.job.is_none() {
            return false;
        }
        if key == Key::Escape {
            self.cancel_network_job();
        }
        true
    }

    /// Modal job clicks: Cancel requests cancellation; clicks
    /// anywhere else are swallowed.
    pub(crate) fn network_job_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.network.job.is_none() {
            return false;
        }
        let (_r, cancel) = Self::network_job_rects(w, h);
        if cancel.contains(Point::new(x, y)) {
            self.cancel_network_job();
        }
        true
    }

    /// Typed/pasted text is swallowed while the job dialog is
    /// modal.
    pub(crate) fn network_job_text(&mut self) -> bool {
        self.network.job.is_some()
    }

    fn network_job_rects(w: f32, h: f32) -> (Rect, Rect) {
        let bw = 520.0f32.min(w - 32.0);
        let bh = 248.0;
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        let cancel = Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0);
        (r, cancel)
    }

    pub(crate) fn draw_network_job(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.network.job else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let (r, cancel) = Self::network_job_rects(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        let rtl = i18n::is_rtl();
        let draw_line = |p: &mut Painter, s: &str, y: f32, size: f32, color: Color| {
            let s = text.fit(s, size, r.width() - 48.0);
            let x = if rtl {
                r.right() - 24.0 - text.width(&s, size)
            } else {
                r.left() + 24.0
            };
            text.draw(p, &s, x, y, size, color);
        };
        draw_line(p, &dlg.title, r.top() + 42.0, 17.0, t.text);
        draw_line(p, &dlg.detail, r.top() + 70.0, 13.0, t.text_muted);
        let (hint1, hint2) = wrap_two_lines(text, &dlg.hint, 12.5, r.width() - 48.0);
        draw_line(p, &hint1, r.top() + 92.0, 12.5, t.text_muted);
        if !hint2.is_empty() {
            draw_line(p, &hint2, r.top() + 112.0, 12.5, t.text_muted);
        }
        let bar = Rect::new(r.left() + 24.0, r.top() + 140.0, r.width() - 48.0, 10.0);
        draw_job_progress(
            p,
            text,
            t,
            bar,
            dlg.worker.done,
            dlg.worker.total,
            dlg.unit,
            dlg.worker.started,
            dlg.worker.cancelling,
            t.accent,
        );
        let label = if dlg.worker.cancelling {
            i18n::t("tools.cancelling_plain")
        } else {
            format!("{} (Esc)", i18n::t("dialog.cancel"))
        };
        self.draw_segment(p, text, cancel, &label, false);
    }

    // ---- remote delete confirmation -------------------------------------
    fn confirm_delete_rects(w: f32, h: f32) -> (Rect, Rect, Rect) {
        let bw = 520.0f32.min(w - 32.0);
        let bh = 252.0;
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        let cancel = Rect::new(r.left() + 24.0, r.bottom() - 60.0, 160.0, 36.0);
        let delete = Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0);
        (r, cancel, delete)
    }

    pub(crate) fn draw_network_confirm_delete(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        w: f32,
        h: f32,
    ) {
        let Some(pending) = &self.network.confirm_delete else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let (r, cancel, delete) = Self::confirm_delete_rects(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.danger);
        let rtl = i18n::is_rtl();
        let draw_line = |p: &mut Painter, s: &str, y: f32, size: f32, color: Color| {
            let s = text.fit(s, size, r.width() - 48.0);
            let x = if rtl {
                r.right() - 24.0 - text.width(&s, size)
            } else {
                r.left() + 24.0
            };
            text.draw(p, &s, x, y, size, color);
        };
        draw_line(
            p,
            &i18n::t("net.delete_confirm_title"),
            r.top() + 44.0,
            17.0,
            t.text,
        );
        let detail = if pending.is_dir && !pending.is_symlink {
            i18n::tf("net.delete_confirm_folder", &[("name", &pending.name)])
        } else {
            i18n::tf("net.delete_confirm_detail", &[("name", &pending.name)])
        };
        draw_line(p, &detail, r.top() + 78.0, 13.5, t.text_muted);
        draw_line(
            p,
            &i18n::t("net.delete_confirm_permanent"),
            r.top() + 104.0,
            13.5,
            t.danger,
        );
        self.draw_segment(
            p,
            text,
            cancel,
            &format!("{} (Esc)", i18n::t("dialog.cancel")),
            false,
        );
        p.rounded_rect(delete, 6.0, t.danger);
        let label = i18n::t("net.delete_button");
        let tw = text.width(&label, 13.0);
        text.draw(
            p,
            &label,
            delete.left() + (delete.width() - tw) / 2.0,
            delete.center().y + 5.0,
            13.0,
            t.accent_text,
        );
    }

    fn network_confirm_delete(&mut self) {
        let Some(pending) = self.network.confirm_delete.take() else {
            return;
        };
        let detail = pending.name.clone();
        self.start_network_session_op(
            i18n::t("net.deleting_title"),
            detail,
            SessionOp::Delete {
                rel: pending.rel,
                name: pending.name,
                is_dir: pending.is_dir,
                is_symlink: pending.is_symlink,
            },
        );
    }

    fn network_open_entry(&mut self, idx: usize) {
        let Some(session) = &self.network.session else {
            return;
        };
        let Some(entry) = session.entries.get(idx).cloned() else {
            return;
        };
        if entry.is_dir {
            let dir = join_remote(&session.dir, &entry.name);
            let detail = format!("/{dir}");
            self.start_network_session_op(
                i18n::t("net.loading_title"),
                detail,
                SessionOp::Browse { dir },
            );
        } else {
            // Download to a temp file and open it with the OS
            // handler, on completion of the worker job.
            let rel = join_remote(&session.dir, &entry.name);
            self.start_network_session_op(
                i18n::t("net.downloading_title"),
                entry.name.clone(),
                SessionOp::OpenFile {
                    rel,
                    name: entry.name.clone(),
                    size: entry.size,
                },
            );
        }
    }

    fn network_up(&mut self) {
        let Some(session) = &self.network.session else {
            return;
        };
        if let Some(parent) = parent_remote(&session.dir.clone()) {
            let detail = if parent.is_empty() {
                "/".to_string()
            } else {
                format!("/{parent}")
            };
            self.start_network_session_op(
                i18n::t("net.loading_title"),
                detail,
                SessionOp::Browse { dir: parent },
            );
        }
    }

    /// Ctrl+D: download the selected entry into ~/Downloads
    /// (never overwriting: a taken name gets a " (2)" suffix).
    /// Files and folders (recursively) work on every protocol.
    fn network_download_selected(&mut self) {
        let Some(session) = &self.network.session else {
            return;
        };
        let Some(entry) = session
            .selected
            .and_then(|i| session.entries.get(i).cloned())
        else {
            return;
        };
        let Some(home) = crabby_core::home_dir() else {
            if let Some(s) = &mut self.network.session {
                s.status = i18n::t("net.no_downloads_dir");
            }
            return;
        };
        let downloads = home.join("Downloads");
        if let Err(e) = std::fs::create_dir_all(&downloads) {
            if let Some(s) = &mut self.network.session {
                s.status = i18n::tf("common.save_failed", &[("error", &e.to_string())]);
            }
            return;
        }
        let dest = unique_download_path(&downloads, &entry.name, entry.is_dir);
        let rel = join_remote(&session.dir, &entry.name);
        self.start_network_session_op(
            i18n::t("net.downloading_title"),
            entry.name.clone(),
            SessionOp::Download {
                rel,
                name: entry.name.clone(),
                is_dir: entry.is_dir,
                size: entry.size,
                dest,
            },
        );
    }

    /// Screenshot scene (`network-ftp`): connect to an in-process
    /// mock FTP server (real protocol, loopback only) so the
    /// listing, header hints, and selection render exactly as a
    /// live FTP session would. The mock advertises MLST in FEAT
    /// and serves an MLSD listing, so the date column shows the
    /// UTC modify timestamps MLSD provides. The mock thread ends
    /// with the process; nothing is downloaded or deleted.
    pub(crate) fn seed_network_ftp_scene(&mut self) {
        use std::io::{BufRead, BufReader, Write};
        // Fixed loopback port keeps screenshots deterministic;
        // fall back to ephemeral when it is taken.
        let listener = std::net::TcpListener::bind("127.0.0.1:2121")
            .or_else(|_| std::net::TcpListener::bind("127.0.0.1:0"));
        let Ok(listener) = listener else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut writer) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<std::net::TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "FEAT" {
                    reply(
                        "211-Features:\r\n MLST type*;size*;modify*;perm*;UNIX.mode*;\r\n UTF8\r\n211 End\r\n",
                    );
                } else if line.starts_with("OPTS MLST") {
                    reply("200 MLST OPTS ok\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let Ok(dl) = std::net::TcpListener::bind("127.0.0.1:0") else {
                        break;
                    };
                    let p = dl.local_addr().map(|a| a.port()).unwrap_or(0);
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MLSD") {
                    reply("150 listing\r\n");
                    if let Some(dl) = data_listener.take() {
                        if let Ok((mut data, _)) = dl.accept() {
                            let _ = data.write_all(
                                concat!(
                                "type=cdir;modify=20261213120000;UNIX.mode=0755; /pub\r\n",
                                "type=dir;modify=20261213000102;UNIX.mode=0755; Photos\r\n",
                                "type=dir;modify=20261210143000;UNIX.mode=0755; Documents\r\n",
                                "type=file;size=12345;modify=20261213120000;UNIX.mode=0644; report final.pdf\r\n",
                                "type=file;size=2048;modify=20261209081530;UNIX.mode=0644; notes.txt\r\n",
                            )
                                .as_bytes(),
                            );
                        }
                    }
                    reply("226 done\r\n");
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    if let Some(dl) = data_listener.take() {
                        if let Ok((mut data, _)) = dl.accept() {
                            let _ = data.write_all(
                                concat!(
                                "drwxr-xr-x 2 roshan staff 4096 Dec 13 2026 Photos\r\n",
                                "drwxr-xr-x 2 roshan staff 4096 Dec 13 2026 Documents\r\n",
                                "-rw-r--r-- 1 roshan staff 12345 Dec 13 2026 report final.pdf\r\n",
                                "-rw-r--r-- 1 roshan staff 2048 Dec 13 2026 notes.txt\r\n",
                            )
                                .as_bytes(),
                            );
                        }
                    }
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        self.network_connect_url(&format!("ftp://{addr}/pub"));
        self.wait_network_job();
        if let Some(session) = &mut self.network.session {
            // Select the folder Ctrl+D / Del would act on.
            session.selected = session.entries.iter().position(|e| e.name == "Photos");
            session.status = String::new();
        }
    }

    /// Del: remote delete is permanent (no trash), so it is
    /// always confirmation-gated before the worker starts.
    fn network_delete_selected(&mut self) {
        if let Some(session) = &mut self.network.session {
            if !session.protocol.writable() {
                session.status = i18n::t("net.http_read_only");
                return;
            }
            if let Some(entry) = session
                .selected
                .and_then(|i| session.entries.get(i).cloned())
            {
                let rel = join_remote(&session.dir, &entry.name);
                self.network.confirm_delete = Some(PendingRemoteDelete {
                    rel,
                    name: entry.name.clone(),
                    is_dir: entry.is_dir,
                    is_symlink: entry.is_symlink,
                });
            }
        }
    }

    fn network_start_rename(&mut self) {
        if let Some(session) = &mut self.network.session {
            if !session.protocol.writable() {
                session.status = i18n::t("net.http_read_only");
                return;
            }
            if let Some(entry) = session
                .selected
                .and_then(|i| session.entries.get(i).cloned())
            {
                let mut field = TextField::new(ui::WidgetId(41), &i18n::t("common.name"));
                field.set_text(entry.name.clone());
                field.select_all();
                session.rename = Some(field);
            }
        }
    }

    fn network_commit_rename(&mut self) {
        let Some(session) = &mut self.network.session else {
            return;
        };
        let Some(field) = session.rename.take() else {
            return;
        };
        let new_name = field.text().trim().to_string();
        let Some(entry) = session
            .selected
            .and_then(|i| session.entries.get(i).cloned())
        else {
            return;
        };
        if new_name == entry.name {
            return;
        }
        let rel = join_remote(&session.dir, &entry.name);
        let detail = format!("{} \u{2192} {}", entry.name, new_name);
        self.start_network_session_op(
            i18n::t("net.loading_title"),
            detail,
            SessionOp::Rename { rel, new_name },
        );
    }

    fn network_new_folder(&mut self) {
        let Some(session) = &mut self.network.session else {
            return;
        };
        if !session.protocol.writable() {
            session.status = i18n::t("net.http_read_only");
            return;
        }
        let mut name = i18n::t("common.new_folder");
        let mut n = 2;
        while session.entries.iter().any(|e| e.name == name) {
            name = i18n::tf(
                "common.new_folder_n",
                &[("count", &i18n::fmt_int(n as i64))],
            );
            n += 1;
        }
        let detail = name.clone();
        self.start_network_session_op(
            i18n::t("net.loading_title"),
            detail,
            SessionOp::NewFolder { name },
        );
    }

    /// Paste local files into the remote folder (upload). Returns true
    /// when a network session consumed the paste.
    pub(crate) fn network_paste(&mut self, text: &str) -> bool {
        if self.network.job.is_some() || self.network.confirm_delete.is_some() {
            return true; // modal owns the paste; never fall through to local paste
        }
        if self.network.session.is_none() {
            return false;
        }
        // Same clipboard formats as local paste (marker, uri-list,
        // GNOME copied-files, plain paths).
        let Some(clip) = crabby_core::parse_clipboard_text(text) else {
            return false;
        };
        let paths: Vec<PathBuf> = clip.paths.clone();
        if paths.is_empty() {
            return false;
        }
        let session = self.network.session.as_mut().unwrap();
        if !session.protocol.writable() {
            session.status = i18n::t("net.http_read_only");
            return true;
        }
        let detail = i18n::tf(
            "net.upload_detail",
            &[("count", &i18n::fmt_int(paths.len() as i64))],
        );
        self.start_network_session_op(
            i18n::t("net.uploading_title"),
            detail,
            SessionOp::Upload { paths },
        );
        true
    }

    // ---- input -------------------------------------------------------------
    /// Some(quit) if the connect dialog or remote listing consumed it.
    pub(crate) fn network_key(&mut self, key: Key, mods: Modifiers) -> Option<bool> {
        if self.network.job.is_some() {
            self.network_job_key(key);
            return Some(false);
        }
        if self.network.confirm_delete.is_some() {
            match key {
                Key::Enter => self.network_confirm_delete(),
                Key::Escape => self.network.confirm_delete = None,
                _ => {}
            }
            return Some(false);
        }
        if self.network.pending_host_key.is_some() {
            match key {
                Key::Enter => self.network_trust_host_key(),
                Key::Escape => self.network_reject_host_key(),
                _ => {}
            }
            return Some(false);
        }
        if self.network.dialog.is_some() {
            match key {
                Key::Escape => self.network.dialog = None,
                Key::Tab => {
                    if let Some(d) = &mut self.network.dialog {
                        d.focus = (d.focus + if mods.shift { 2 } else { 1 }) % 3;
                    }
                }
                Key::Enter => self.network_connect_from_dialog(),
                _ => {
                    if let Some(d) = &mut self.network.dialog {
                        let field = match d.focus {
                            0 => &mut d.url,
                            1 => &mut d.username,
                            _ => &mut d.password,
                        };
                        Self::edit_field_key(field, key, mods);
                    }
                }
            }
            return Some(false);
        }
        if self
            .network
            .session
            .as_ref()
            .is_some_and(|s| s.rename.is_some())
        {
            match key {
                Key::Enter => self.network_commit_rename(),
                Key::Escape => {
                    if let Some(s) = &mut self.network.session {
                        s.rename = None;
                    }
                }
                _ => {
                    if let Some(field) = self
                        .network
                        .session
                        .as_mut()
                        .and_then(|s| s.rename.as_mut())
                    {
                        Self::edit_field_key(field, key, mods);
                    }
                }
            }
            return Some(false);
        }
        if self.network.session.is_some() && self.focus == Focus::None {
            match key {
                Key::F(2) => {
                    self.network_start_rename();
                    return Some(false);
                }
                Key::Up | Key::Down => {
                    if let Some(s) = &mut self.network.session {
                        if !s.entries.is_empty() {
                            let cur = s.selected.unwrap_or(0) as isize;
                            let next = if key == Key::Down { cur + 1 } else { cur - 1 };
                            s.selected = Some(next.clamp(0, s.entries.len() as isize - 1) as usize);
                        }
                    }
                    return Some(false);
                }
                Key::Enter => {
                    if let Some(idx) = self.network.session.as_ref().and_then(|s| s.selected) {
                        self.network_open_entry(idx);
                    }
                    return Some(false);
                }
                Key::Backspace => {
                    self.network_up();
                    return Some(false);
                }
                Key::Delete => {
                    self.network_delete_selected();
                    return Some(false);
                }
                Key::Char('d' | 'D') if mods.primary() && !mods.shift => {
                    self.network_download_selected();
                    return Some(false);
                }
                Key::F(5) => {
                    if let Some(s) = &self.network.session {
                        let dir = s.dir.clone();
                        let detail = if dir.is_empty() {
                            "/".to_string()
                        } else {
                            format!("/{dir}")
                        };
                        self.start_network_session_op(
                            i18n::t("net.loading_title"),
                            detail,
                            SessionOp::Browse { dir },
                        );
                    }
                    return Some(false);
                }
                Key::Escape => {
                    self.network_disconnect();
                    return Some(false);
                }
                Key::Char('n' | 'N') if mods.primary() && mods.shift => {
                    self.network_new_folder();
                    return Some(false);
                }
                _ => {}
            }
        }
        None
    }

    pub(crate) fn network_text(&mut self, s: &str) -> bool {
        if self.network.job.is_some() || self.network.confirm_delete.is_some() {
            return true;
        }
        if self.network.pending_host_key.is_some() {
            return true; // swallow typing while the prompt is up
        }
        if let Some(field) = self
            .network
            .session
            .as_mut()
            .and_then(|s| s.rename.as_mut())
        {
            field.insert(s);
            return true;
        }
        if let Some(d) = &mut self.network.dialog {
            match d.focus {
                0 => d.url.insert(s),
                1 => d.username.insert(s),
                _ => d.password.insert(s),
            }
            return true;
        }
        false
    }

    // ---- layout --------------------------------------------------------------
    fn connect_rect(w: f32, h: f32) -> Rect {
        let bw = 520.0f32.min(w - 48.0).max(320.0);
        let bh = 456.0f32.min(h - 48.0).max(360.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }
    fn chip_rect(r: Rect, i: usize) -> Rect {
        let cw = (r.width() - 48.0 - 32.0) / 5.0;
        Rect::new(
            r.left() + 24.0 + i as f32 * (cw + 8.0),
            r.top() + 84.0,
            cw,
            36.0,
        )
    }
    fn dlg_field_rect(r: Rect, i: usize) -> Rect {
        Rect::new(
            r.left() + 24.0,
            r.top() + 152.0 + i as f32 * 64.0,
            r.width() - 48.0,
            36.0,
        )
    }
    fn save_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.top() + 340.0, 320.0, 28.0)
    }
    fn connect_btn_rect(r: Rect) -> Rect {
        Rect::new(r.right() - 24.0 - 140.0, r.bottom() - 60.0, 140.0, 36.0)
    }
    fn hostkey_rect(w: f32, h: f32) -> Rect {
        let bw = 560.0f32.min(w - 48.0).max(340.0);
        let bh = 348.0f32.min(h - 48.0).max(300.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }
    fn hostkey_trust_rect(r: Rect) -> Rect {
        Rect::new(r.right() - 24.0 - 170.0, r.bottom() - 60.0, 170.0, 36.0)
    }
    fn hostkey_cancel_rect(r: Rect) -> Rect {
        Rect::new(r.right() - 24.0 - 288.0, r.bottom() - 60.0, 110.0, 36.0)
    }
    fn cancel_btn_rect(r: Rect) -> Rect {
        // Right-aligned pair with Connect (8px gap), WinUI style.
        Rect::new(r.right() - 24.0 - 258.0, r.bottom() - 60.0, 110.0, 36.0)
    }

    /// Sidebar NETWORK rows: (rect, saved-index or None for Connect…).
    pub(crate) fn network_sidebar_rows(&self, h: f32) -> (f32, Vec<(Rect, Option<usize>)>) {
        // Below the PINNED section when favorites exist (zero-height
        // otherwise, so the layout is unchanged without favorites).
        let header_y = self.pinned_sidebar_bottom(h) + 14.0;
        let card_y = h - STATUS_H - self.terminal.height() - 104.0;
        let mut rows = Vec::new();
        let mut y = header_y + 18.0;
        // Connect… first, then saved connections that fit above the card.
        rows.push((
            Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
            None,
        ));
        y += 42.0;
        for i in 0..self.network.saved.len() {
            if y + 36.0 > card_y - 8.0 {
                break;
            }
            rows.push((
                Rect::new(self.sidebar_x() + 10.0, y, SIDEBAR_W - 20.0, 36.0),
                Some(i),
            ));
            y += 42.0;
        }
        (header_y, rows)
    }

    pub(crate) fn network_sidebar_click(&mut self, x: f32, y: f32, h: f32) -> bool {
        if self.network.job.is_some() || self.network.confirm_delete.is_some() {
            return true;
        }
        let (_, rows) = self.network_sidebar_rows(h);
        for (r, idx) in rows {
            if r.contains(Point::new(x, y)) {
                match idx {
                    None => self.open_network_dialog(None),
                    Some(i) => self.network_open_saved(i),
                }
                return true;
            }
        }
        false
    }

    pub(crate) fn network_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.network.job.is_some() {
            return self.network_job_click(x, y, w, h);
        }
        if self.network.confirm_delete.is_some() {
            let (r, cancel, delete) = Self::confirm_delete_rects(w, h);
            let pt = Point::new(x, y);
            if delete.contains(pt) {
                self.network_confirm_delete();
            } else if cancel.contains(pt) || !r.contains(pt) {
                self.network.confirm_delete = None;
            }
            return true;
        }
        if self.network.pending_host_key.is_some() {
            let r = Self::hostkey_rect(w, h);
            let pt = Point::new(x, y);
            if Self::hostkey_trust_rect(r).contains(pt) {
                self.network_trust_host_key();
            } else if Self::hostkey_cancel_rect(r).contains(pt) || !r.contains(pt) {
                self.network_reject_host_key();
            }
            return true;
        }
        if self.network.dialog.is_some() {
            let r = Self::connect_rect(w, h);
            let pt = Point::new(x, y);
            if Self::connect_btn_rect(r).contains(pt) {
                self.network_connect_from_dialog();
            } else if Self::cancel_btn_rect(r).contains(pt) || !r.contains(pt) {
                self.network.dialog = None;
            } else if Self::save_rect(r).contains(pt) {
                if let Some(d) = &mut self.network.dialog {
                    d.save = !d.save;
                }
            } else {
                for (i, proto) in Protocol::ALL.iter().enumerate() {
                    if Self::chip_rect(r, i).contains(pt) {
                        if let Some(d) = &mut self.network.dialog {
                            d.protocol = *proto;
                        }
                        return true;
                    }
                }
                for i in 0..3 {
                    if Self::dlg_field_rect(r, i).contains(pt) {
                        if let Some(d) = &mut self.network.dialog {
                            d.focus = i;
                        }
                        break;
                    }
                }
            }
            return true;
        }
        // Remote listing rows.
        if self.network.session.is_some()
            && x >= self.content_left(w)
            && x < self.content_right(w)
            && y >= content_top()
        {
            // Disconnect button (header right) handled in header zone;
            // here: row select / double-click open.
            let row_h = self.row_h();
            let top = content_top();
            let scroll = self
                .network
                .session
                .as_ref()
                .map(|s| s.scroll)
                .unwrap_or(0.0);
            let idx = ((y - top + scroll) / row_h).floor();
            if idx >= 0.0 {
                let idx = idx as usize;
                let entry = self
                    .network
                    .session
                    .as_ref()
                    .and_then(|s| s.entries.get(idx).cloned());
                if let Some(entry) = entry {
                    if let Some(s) = &mut self.network.session {
                        s.selected = Some(idx);
                    }
                    let key = PathBuf::from(format!(
                        "net://{}/{}",
                        self.network
                            .session
                            .as_ref()
                            .map(|s| s.dir.clone())
                            .unwrap_or_default(),
                        entry.name
                    ));
                    let now = Instant::now();
                    let double = register_click(&mut self.last_click, key, now);
                    if double || self.settings.single_click {
                        self.network_open_entry(idx);
                    }
                    return true;
                }
            }
            return true;
        }
        false
    }

    pub(crate) fn network_wheel(&mut self, delta_y: f32) -> bool {
        let row_h = self.row_h();
        if let Some(s) = &mut self.network.session {
            let max = (s.entries.len() as f32 * row_h).max(0.0);
            s.scroll = (s.scroll + delta_y * 3.0).clamp(0.0, max);
            return true;
        }
        false
    }

    // ---- drawing -------------------------------------------------------------
    pub(crate) fn draw_network_sidebar(&self, p: &mut Painter, text: &TextRenderer, h: f32) {
        let t = &self.theme;
        let (header_y, rows) = self.network_sidebar_rows(h);
        let header = text.fit(&i18n::t("sidebar.network"), 11.0, SIDEBAR_W - 36.0);
        text.draw(
            p,
            &header,
            sidebar_text_x(text, &header, 11.0, self.win_w, 18.0),
            header_y + 12.0,
            11.0,
            t.text_muted,
        );
        for (r, idx) in rows {
            let (label, active) = match idx {
                None => (i18n::t("sidebar.connect"), false),
                Some(i) => {
                    let c = &self.network.saved[i];
                    let active = self
                        .network
                        .session
                        .as_ref()
                        .map(|s| s.url == c.url && s.protocol == c.protocol)
                        .unwrap_or(false);
                    (c.name.clone(), active)
                }
            };
            if active || r.contains(self.hover) {
                p.rounded_rect(
                    r,
                    8.0,
                    if active {
                        t.surface_selected
                    } else {
                        t.surface_hover
                    },
                );
            }
            let rtl = i18n::is_rtl();
            crate::icons::glyph(
                p,
                Rect::new(
                    if rtl {
                        r.right() - 30.0
                    } else {
                        r.left() + 10.0
                    },
                    r.top() + 8.0,
                    20.0,
                    20.0,
                ),
                crate::icons::Glyph::Globe,
                t.accent,
            );
            let fitted = text.fit(&label, t.font_size, r.width() - 48.0);
            text.draw(
                p,
                &fitted,
                if rtl {
                    r.right() - 42.0 - text.width(&fitted, t.font_size)
                } else {
                    r.left() + 42.0
                },
                r.top() + 24.0,
                t.font_size,
                t.text,
            );
        }
    }

    pub(crate) fn draw_network_listing(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        right: f32,
        top: f32,
        content_h: f32,
    ) {
        let Some(s) = self.network_view() else {
            return;
        };
        let t = &self.theme;
        let list_x = self.content_left(self.win_w);
        let list_w = right - list_x;
        if s.entries.is_empty() {
            let msg = i18n::t("common.empty_folder");
            text.draw(
                p,
                &msg,
                list_x + (list_w - text.width(&msg, 14.0)) / 2.0,
                top + 64.0,
                14.0,
                t.text_muted,
            );
            return;
        }
        let row_h = self.row_h();
        let first = (s.scroll / row_h).floor().max(0.0) as usize;
        let visible = (content_h / row_h).ceil() as usize + 1;
        for i in first..(first + visible).min(s.entries.len()) {
            let e = &s.entries[i];
            let y = top + i as f32 * row_h - s.scroll;
            if s.selected == Some(i) {
                p.rounded_rect(
                    Rect::new(list_x + 10.0, y + 2.0, list_w - 20.0, row_h - 4.0),
                    8.0,
                    t.surface_selected,
                );
            }
            p.rounded_rect(
                Rect::new(list_x + 18.0, y + (row_h - 22.0) / 2.0, 22.0, 22.0),
                5.0,
                if e.is_dir {
                    t.accent.with_alpha(70)
                } else {
                    t.surface_hover
                },
            );
            if s.selected == Some(i) {
                if let Some(field) = s.rename {
                    self.draw_field(
                        p,
                        text,
                        Rect::new(
                            list_x + 52.0,
                            y + (row_h - 30.0) / 2.0,
                            (list_w * 0.44 - 64.0).max(120.0),
                            30.0,
                        ),
                        field,
                        true,
                    );
                } else {
                    text.draw(
                        p,
                        &text.fit(&e.name, t.font_size, (list_w * 0.44 - 74.0).max(40.0)),
                        list_x + 58.0,
                        y + row_h / 2.0 + 5.0,
                        t.font_size,
                        t.text,
                    );
                }
            } else {
                text.draw(
                    p,
                    &text.fit(&e.name, t.font_size, (list_w * 0.44 - 74.0).max(40.0)),
                    list_x + 58.0,
                    y + row_h / 2.0 + 5.0,
                    t.font_size,
                    t.text,
                );
            }
            text.draw(
                p,
                &text.fit(
                    &e.kind_label(),
                    13.0,
                    (right - 380.0 - (list_x + list_w * 0.44) - 16.0).max(24.0),
                ),
                list_x + list_w * 0.44,
                y + row_h / 2.0 + 5.0,
                13.0,
                t.text_muted,
            );
            let size = if e.is_dir {
                "—".to_string()
            } else {
                i18n::fmt_size(e.size)
            };
            text.draw(
                p,
                &size,
                right - 380.0,
                y + row_h / 2.0 + 5.0,
                13.0,
                t.text_muted,
            );
            if e.modified_unix > 0 {
                text.draw(
                    p,
                    &i18n::fmt_date(e.modified_unix),
                    right - 280.0,
                    y + row_h / 2.0 + 5.0,
                    13.0,
                    t.text_muted,
                );
            }
        }
    }

    pub(crate) fn draw_connect_dialog(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.network.dialog else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::connect_rect(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        text.draw(
            p,
            &text.fit(&i18n::t("net.connect_title"), 20.0, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 44.0,
            20.0,
            t.text,
        );
        text.draw(
            p,
            &i18n::t("common.protocol"),
            r.left() + 24.0,
            r.top() + 76.0,
            12.5,
            t.text_muted,
        );
        for (i, proto) in Protocol::ALL.iter().enumerate() {
            let chip = Self::chip_rect(r, i);
            let on = dlg.protocol == *proto;
            p.rounded_rect(
                chip,
                6.0,
                if on {
                    t.surface_selected
                } else {
                    t.surface_hover
                },
            );
            if on {
                p.border(chip, 6.0, 1.0, t.accent);
            } else {
                p.border(chip, 6.0, 1.0, t.border);
            }
            let tw = text.width(proto.label(), 13.0);
            text.draw(
                p,
                proto.label(),
                chip.left() + (chip.width() - tw) / 2.0,
                chip.center().y + 5.0,
                13.0,
                if on { t.accent } else { t.text },
            );
        }
        let labels = [
            i18n::t("common.server_address"),
            i18n::t("common.username"),
            i18n::t("common.password"),
        ];
        let hints = [
            dlg.protocol.example().to_string(),
            i18n::t(if dlg.protocol == Protocol::Sftp {
                "net.username_required_sftp"
            } else {
                "net.username_optional_hint"
            }),
            i18n::t(if dlg.protocol == Protocol::Sftp {
                "net.password_key_hint"
            } else {
                "net.password_memory_hint"
            }),
        ];
        for i in 0..3 {
            let fr = Self::dlg_field_rect(r, i);
            text.draw(p, &labels[i], fr.left(), fr.top() - 8.0, 12.5, t.text_muted);
            if i == 2 {
                // Masked password field.
                p.rounded_rect(fr, 6.0, t.control);
                p.border(
                    fr,
                    6.0,
                    if dlg.focus == 2 { 2.0 } else { 1.0 },
                    if dlg.focus == 2 { t.accent } else { t.border },
                );
                let shown = if dlg.password.text().is_empty() {
                    hints[2].to_string()
                } else {
                    "•".repeat(dlg.password.text().chars().count().min(40))
                };
                text.draw(
                    p,
                    &text.fit(&shown, t.font_size, fr.width() - 24.0),
                    fr.left() + 12.0,
                    fr.center().y + 5.0,
                    t.font_size,
                    if dlg.password.text().is_empty() {
                        t.text_muted
                    } else {
                        t.text
                    },
                );
            } else {
                let field = if i == 0 { &dlg.url } else { &dlg.username };
                if field.text().is_empty() {
                    // Draw with hint as placeholder via a temp field.
                    let mut tmp = TextField::new(ui::WidgetId(90 + i as u32), &hints[i]);
                    tmp.set_text("");
                    self.draw_field(p, text, fr, &tmp, dlg.focus == i);
                } else {
                    self.draw_field(p, text, fr, field, dlg.focus == i);
                }
            }
        }
        // Save toggle
        let sr = Self::save_rect(r);
        let box_r = Rect::new(sr.left(), sr.center().y - 10.0, 20.0, 20.0);
        p.rounded_rect(box_r, 5.0, if dlg.save { t.accent } else { t.control });
        p.border(box_r, 5.0, 1.0, if dlg.save { t.accent } else { t.border });
        if dlg.save {
            let c = box_r.center();
            p.line(
                Point::new(c.x - 5.0, c.y + 0.5),
                Point::new(c.x - 1.5, c.y + 4.0),
                2.0,
                t.accent_text,
            );
            p.line(
                Point::new(c.x - 1.5, c.y + 4.0),
                Point::new(c.x + 5.5, c.y - 4.5),
                2.0,
                t.accent_text,
            );
        }
        text.draw(
            p,
            &text.fit(
                &i18n::t("net.save_connection"),
                13.5,
                r.width() - 48.0 - 30.0,
            ),
            sr.left() + 30.0,
            sr.center().y + 5.0,
            13.5,
            t.text,
        );
        if !dlg.error.is_empty() {
            // Own line between the save row and the buttons; it used
            // to sit on top of the checkbox row.
            text.draw(
                p,
                &text.fit(&dlg.error, 12.5, r.width() - 48.0),
                r.left() + 24.0,
                r.bottom() - 72.0,
                12.5,
                t.danger,
            );
        }
        let cancel = Self::cancel_btn_rect(r);
        p.rounded_rect(cancel, 6.0, t.control);
        p.border(cancel, 6.0, 1.0, t.border);
        let cancel_label = i18n::t("common.cancel");
        text.draw(
            p,
            &cancel_label,
            cancel.center().x - text.width(&cancel_label, 13.5) / 2.0,
            cancel.center().y + 5.0,
            13.5,
            t.text,
        );
        let btn = Self::connect_btn_rect(r);
        p.rounded_rect(btn, 6.0, t.accent);
        let connect_label = i18n::t("common.connect");
        text.draw(
            p,
            &connect_label,
            btn.center().x - text.width(&connect_label, 13.5) / 2.0,
            btn.center().y + 5.0,
            13.5,
            t.accent_text,
        );
    }

    /// SFTP host-key trust prompt (TOFU). Drawn over the connect
    /// dialog; Enter trusts, Escape cancels.
    pub(crate) fn draw_hostkey_prompt(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(pending) = &self.network.pending_host_key else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::hostkey_rect(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(
            r,
            8.0,
            1.0,
            if pending.mismatch { t.danger } else { t.border },
        );
        let title = i18n::t(if pending.mismatch {
            "net.hostkey_changed_title"
        } else {
            "net.hostkey_trust_title"
        });
        text.draw(
            p,
            &title,
            r.left() + 24.0,
            r.top() + 44.0,
            20.0,
            if pending.mismatch { t.danger } else { t.text },
        );
        let lines: Vec<String> = if pending.mismatch {
            vec![
                i18n::tf(
                    "net.hostkey_differs",
                    &[
                        ("host", &pending.host),
                        ("port", &i18n::fmt_int(pending.port as i64)),
                    ],
                ),
                i18n::t("net.hostkey_mismatch_2"),
                i18n::t("net.hostkey_mismatch_3"),
                i18n::t("net.hostkey_mismatch_4"),
            ]
        } else {
            vec![
                i18n::tf(
                    "net.hostkey_first",
                    &[
                        ("host", &pending.host),
                        ("port", &i18n::fmt_int(pending.port as i64)),
                    ],
                ),
                i18n::t("net.hostkey_first_2"),
                i18n::t("net.hostkey_first_3"),
                i18n::t("net.hostkey_first_4"),
            ]
        };
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                &text.fit(line, 13.5, r.width() - 48.0),
                r.left() + 24.0,
                r.top() + 78.0 + i as f32 * 22.0,
                13.5,
                t.text_muted,
            );
        }
        // Key details card.
        let card = Rect::new(r.left() + 24.0, r.top() + 176.0, r.width() - 48.0, 76.0);
        p.rounded_rect(card, 6.0, t.control);
        p.border(card, 6.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::tf("net.hostkey_of", &[("algorithm", &pending.info.algorithm)]),
            card.left() + 14.0,
            card.top() + 28.0,
            13.0,
            t.text_muted,
        );
        text.draw(
            p,
            &text.fit(&pending.info.fingerprint, 14.0, card.width() - 28.0),
            card.left() + 14.0,
            card.top() + 56.0,
            14.0,
            t.text,
        );
        let cancel = Self::hostkey_cancel_rect(r);
        p.rounded_rect(cancel, 6.0, t.control);
        p.border(cancel, 6.0, 1.0, t.border);
        let cancel_label = i18n::t("common.cancel");
        text.draw(
            p,
            &cancel_label,
            cancel.center().x - text.width(&cancel_label, 13.5) / 2.0,
            cancel.center().y + 5.0,
            13.5,
            t.text,
        );
        let trust = Self::hostkey_trust_rect(r);
        let trust_label = i18n::t(if pending.mismatch {
            "net.replace_key"
        } else {
            "net.trust_connect"
        });
        p.rounded_rect(
            trust,
            6.0,
            if pending.mismatch { t.danger } else { t.accent },
        );
        text.draw(
            p,
            &trust_label,
            trust.center().x - text.width(&trust_label, 13.5) / 2.0,
            trust.center().y + 5.0,
            13.5,
            t.accent_text,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_download_path_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("crabby-ftp-download-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            unique_download_path(&dir, "report.pdf", false),
            dir.join("report.pdf")
        );
        std::fs::write(dir.join("report.pdf"), b"x").unwrap();
        assert_eq!(
            unique_download_path(&dir, "report.pdf", false),
            dir.join("report (2).pdf")
        );
        std::fs::create_dir(dir.join("Photos")).unwrap();
        assert_eq!(
            unique_download_path(&dir, "Photos", true),
            dir.join("Photos (2)")
        );
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        assert_eq!(
            unique_download_path(&dir, ".hidden", false),
            dir.join(".hidden (2)")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_paths_join_and_parent() {
        assert_eq!(join_remote("", "a.txt"), "a.txt");
        assert_eq!(join_remote("docs", "a.txt"), "docs/a.txt");
        assert_eq!(join_remote("/docs/", "/a.txt"), "docs/a.txt");
        assert_eq!(parent_remote(""), None);
        assert_eq!(parent_remote("docs"), Some(String::new()));
        assert_eq!(parent_remote("a/b/c"), Some("a/b".to_string()));
    }

    #[test]
    fn credentials_stripped_from_saved_url() {
        let (clean, user) = strip_url_credentials("https://alice:s3cret@host.example/dav");
        assert_eq!(clean, "https://host.example/dav");
        assert_eq!(user.as_deref(), Some("alice"));
        let (clean, user) = strip_url_credentials("smb://server/share");
        assert_eq!(clean, "smb://server/share");
        assert_eq!(user, None);
    }

    #[test]
    fn saved_roundtrip_never_contains_password() {
        let saved = vec![SavedConnection {
            name: "nas (SMB)".into(),
            protocol: Protocol::Smb,
            url: "smb://nas/share".into(),
            username: "alice".into(),
        }];
        let text = serialize_saved(&saved);
        assert!(!text.to_lowercase().contains("password"));
        assert_eq!(parse_saved(&text), saved);
        // Even a hand-edited file with credentials in the URL is cleaned.
        let dirty = "[connection.0]\nname = \"x\"\nprotocol = \"webdav\"\nurl = \"https://bob:hunter2@h/dav\"\nusername = \"bob\"\n";
        let parsed = parse_saved(dirty);
        assert_eq!(parsed[0].url, "https://h/dav");
        assert!(!format!("{:?}", parsed).contains("hunter2"));
    }

    #[test]
    fn protocol_inference_and_normalize() {
        assert_eq!(protocol_from_url("smb://s/share"), Some(Protocol::Smb));
        assert_eq!(protocol_from_url("ftp://s/"), Some(Protocol::Ftp));
        assert_eq!(protocol_from_url("davs://s/"), Some(Protocol::WebDav));
        assert_eq!(protocol_from_url("https://s/"), None);
        assert_eq!(
            normalize_url(Protocol::WebDav, "dav://h/dav"),
            "http://h/dav"
        );
        assert_eq!(normalize_url(Protocol::Smb, "nas/share"), "smb://nas/share");
        assert_eq!(normalize_url(Protocol::Ftp, "ftp://h/pub"), "ftp://h/pub");
        assert_eq!(
            protocol_from_url("sftp://alice@nas/home/alice"),
            Some(Protocol::Sftp)
        );
        assert_eq!(protocol_from_url("ssh://nas/"), Some(Protocol::Sftp));
        assert_eq!(
            normalize_url(Protocol::Sftp, "ssh://nas/home"),
            "sftp://nas/home"
        );
        assert_eq!(
            normalize_url(Protocol::Sftp, "nas.example"),
            "sftp://nas.example"
        );
        assert_eq!(Protocol::from_id("sftp"), Some(Protocol::Sftp));
        // Credentials are stripped from saved SFTP URLs too.
        let (clean, user) = strip_url_credentials("sftp://alice:s3cret@nas/home/alice");
        assert_eq!(clean, "sftp://nas/home/alice");
        assert_eq!(user.as_deref(), Some("alice"));
    }

    #[test]
    fn sftp_mapping() {
        let entries = vec![
            SftpEntry {
                name: ".".into(),
                attrs: crabby_core::sftp::SftpAttrs {
                    permissions: Some(0o40755),
                    ..Default::default()
                },
            },
            SftpEntry {
                name: "docs".into(),
                attrs: crabby_core::sftp::SftpAttrs {
                    permissions: Some(0o40755),
                    mtime_unix: Some(1700000000),
                    ..Default::default()
                },
            },
            SftpEntry {
                name: "notes.txt".into(),
                attrs: crabby_core::sftp::SftpAttrs {
                    size: Some(42),
                    permissions: Some(0o100644),
                    mtime_unix: Some(1700000000),
                    ..Default::default()
                },
            },
        ];
        let mapped = sftp_to_remote(&entries);
        assert_eq!(mapped.len(), 2);
        assert!(mapped[0].is_dir);
        assert_eq!(mapped[1].size, 42);
        assert_eq!(mapped[1].modified_unix, 1700000000);
    }

    #[test]
    fn dav_mapping_drops_self_and_maps_fields() {
        let entries = vec![
            DavEntry {
                href: "/dav/docs/".into(),
                display_name: "docs".into(),
                is_collection: true,
                content_length: None,
                content_type: None,
                last_modified: None,
                etag: None,
                creation_date: None,
                status: 200,
            },
            DavEntry {
                href: "/dav/docs/report.pdf".into(),
                display_name: "report.pdf".into(),
                is_collection: false,
                content_length: Some(1234),
                content_type: Some("application/pdf".into()),
                last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".into()),
                etag: None,
                creation_date: None,
                status: 200,
            },
            DavEntry {
                href: "/dav/docs/sub/".into(),
                display_name: "sub".into(),
                is_collection: true,
                content_length: None,
                content_type: None,
                last_modified: None,
                etag: None,
                creation_date: None,
                status: 200,
            },
        ];
        let mapped = dav_to_remote(&entries, "docs");
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped[0].name, "report.pdf");
        assert_eq!(mapped[0].size, 1234);
        assert_eq!(mapped[0].modified_unix, 1445412480);
        assert!(mapped[1].is_dir);
    }

    #[test]
    fn ftp_and_smb_mapping() {
        let ftp = vec![
            FtpEntry {
                name: ".".into(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                permissions: "drwxr-xr-x".into(),
                modified: String::new(),
                modified_unix: None,
            },
            FtpEntry {
                name: "file.txt".into(),
                is_dir: false,
                is_symlink: false,
                size: 42,
                permissions: "-rw-r--r--".into(),
                modified: "2026-12-13 12:00:00 UTC".into(),
                modified_unix: Some(1797163200),
            },
        ];
        let mapped = ftp_to_remote(&ftp);
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].size, 42);
        // MLSD UTC timestamp reaches the listing date column.
        assert_eq!(mapped[0].modified_unix, 1797163200);

        let smb = vec![SmbDirEntry {
            name: "Photos".into(),
            is_dir: true,
            size: 0,
            allocation_size: 0,
            file_attributes: 0x10,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 132223104000000000, // 2020-01-01 UTC
            change_time: 0,
            file_index: 0,
            file_id: None,
        }];
        let mapped = smb_to_remote(&smb);
        assert!(mapped[0].is_dir);
        assert_eq!(mapped[0].modified_unix, 1577836800);
    }

    #[test]
    fn smb_security_summary_text() {
        use crabby_core::{SmbCipher, SmbSigningAlgorithm};
        assert_eq!(
            smb_security_summary(
                smb::dialect::SMB_3_1_1,
                true,
                Some(SmbSigningAlgorithm::AesCmac),
                true,
                Some(SmbCipher::Aes128Gcm),
            ),
            "SMB 3.1.1 · encrypted (AES-128-GCM)"
        );
        assert_eq!(
            smb_security_summary(
                smb::dialect::SMB_3_0_2,
                true,
                Some(SmbSigningAlgorithm::AesCmac),
                false,
                Some(SmbCipher::Aes128Ccm),
            ),
            "SMB 3.0.2 · signed (AES-128-CMAC)"
        );
        assert_eq!(
            smb_security_summary(smb::dialect::SMB_2_1, false, None, false, None),
            "SMB 2.1 · unsigned"
        );
    }

    #[test]
    fn http_autoindex_parsing() {
        let html = r#"<html><head><title>Index of /files</title></head><body>
        <a href="?C=N;O=D">Name</a> <a href="../">Parent Directory</a>
        <a href="docs/">docs/</a> <a href="my%20file.txt">my file.txt</a>
        <a href='single.pdf'>single.pdf</a> <a href="https://elsewhere/x">x</a>
        <a href="docs/">dup</a></body></html>"#;
        let entries = parse_http_listing(html);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["docs", "my file.txt", "single.pdf"]);
        assert!(entries[0].is_dir);
        assert!(!entries[1].is_dir);
    }

    // ---- recursive tree walker (in-memory fake server) ----

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum FakeNode {
        Dir,
        File(Vec<u8>),
        /// Symlink/reparse point; `is_dir` mirrors a directory link.
        Link {
            is_dir: bool,
        },
    }

    #[derive(Default)]
    struct FakeTree {
        nodes: std::collections::BTreeMap<String, FakeNode>,
        fail_upload: HashSet<String>,
        fail_delete: HashSet<String>,
        /// Extra listing rows a hostile/buggy server might send.
        extra_listing: HashMap<String, Vec<RemoteEntry>>,
    }

    impl FakeTree {
        fn dir(&mut self, path: &str) {
            self.nodes.insert(path.to_string(), FakeNode::Dir);
        }
        fn file(&mut self, path: &str, data: &[u8]) {
            self.nodes
                .insert(path.to_string(), FakeNode::File(data.to_vec()));
        }
    }

    impl RemoteTreeOps for FakeTree {
        fn tree_list(&mut self, rel: &str) -> Result<Vec<RemoteEntry>, String> {
            if self.nodes.get(rel) != Some(&FakeNode::Dir) {
                return Err(format!("not a directory: {rel}"));
            }
            let prefix = format!("{rel}/");
            let mut out: Vec<RemoteEntry> = self
                .nodes
                .iter()
                .filter_map(|(path, node)| {
                    let name = path.strip_prefix(&prefix)?;
                    if name.contains('/') {
                        return None;
                    }
                    Some(RemoteEntry {
                        name: name.to_string(),
                        is_dir: matches!(node, FakeNode::Dir | FakeNode::Link { is_dir: true }),
                        is_symlink: matches!(node, FakeNode::Link { .. }),
                        size: match node {
                            FakeNode::File(data) => data.len() as u64,
                            _ => 0,
                        },
                        modified_unix: 0,
                    })
                })
                .collect();
            if let Some(extra) = self.extra_listing.get(rel) {
                out.extend(extra.iter().cloned());
            }
            Ok(out)
        }
        fn tree_download(&mut self, rel: &str) -> Result<Vec<u8>, String> {
            match self.nodes.get(rel) {
                Some(FakeNode::File(data)) => Ok(data.clone()),
                _ => Err(format!("no such file: {rel}")),
            }
        }
        fn tree_upload(&mut self, rel: &str, data: &[u8]) -> Result<(), String> {
            if self.fail_upload.contains(rel) {
                return Err("permission denied".to_string());
            }
            let parent = parent_remote(rel).unwrap_or_default();
            if !parent.is_empty() && self.nodes.get(&parent) != Some(&FakeNode::Dir) {
                return Err(format!("parent missing: {parent}"));
            }
            self.file(rel, data);
            Ok(())
        }
        fn tree_mkdir(&mut self, rel: &str) -> Result<(), String> {
            if self.nodes.contains_key(rel) {
                return Err("already exists".to_string());
            }
            self.dir(rel);
            Ok(())
        }
        fn tree_delete(&mut self, rel: &str, is_dir: bool) -> Result<(), String> {
            if self.fail_delete.contains(rel) {
                return Err("permission denied".to_string());
            }
            match self.nodes.get(rel) {
                None => Err(format!("no such entry: {rel}")),
                Some(FakeNode::Dir) => {
                    if !is_dir {
                        return Err("is a directory".to_string());
                    }
                    let prefix = format!("{rel}/");
                    if self.nodes.keys().any(|p| p.starts_with(&prefix)) {
                        return Err("directory not empty".to_string());
                    }
                    self.nodes.remove(rel);
                    Ok(())
                }
                Some(_) => {
                    self.nodes.remove(rel);
                    Ok(())
                }
            }
        }
    }

    fn tree_tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-remote-tree-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn upload_tree_merges_existing_and_reports_partial() {
        let local = tree_tempdir("upload");
        std::fs::write(local.join("a.txt"), b"alpha").unwrap();
        std::fs::create_dir(local.join("sub")).unwrap();
        std::fs::write(local.join("sub/b.txt"), b"beta").unwrap();
        std::fs::create_dir(local.join("empty")).unwrap();
        // A backslash in a filename is only possible on unix; on Windows
        // it is a path separator and the file cannot be created.
        #[cfg(unix)]
        std::fs::write(local.join("back\\slash.txt"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(local.join("a.txt"), local.join("link.txt")).unwrap();

        let mut fake = FakeTree::default();
        fake.dir("Photos");
        fake.file("Photos/keep.txt", b"keep");
        fake.fail_upload.insert("Photos/sub/b.txt".to_string());

        // reject_backslash = the SMB form.
        let report = upload_tree(&mut fake, "Photos", &local, true, &mut |_, _| true).unwrap();
        assert_eq!(report.files_uploaded, 1);
        assert_eq!(report.bytes_uploaded, 5);
        assert_eq!(report.dirs_existing, 1, "Photos merged, not recreated");
        assert_eq!(report.dirs_created, 2, "sub + empty");
        assert_eq!(
            fake.nodes.get("Photos/a.txt"),
            Some(&FakeNode::File(b"alpha".to_vec()))
        );
        assert_eq!(
            fake.nodes.get("Photos/keep.txt"),
            Some(&FakeNode::File(b"keep".to_vec())),
            "merge never deletes remote-only files"
        );
        assert!(fake.nodes.contains_key("Photos/empty"));
        let errors = report.errors.join("\n");
        assert!(errors.contains("Photos/sub/b.txt"), "{errors}");
        #[cfg(unix)]
        assert!(errors.contains("back\\slash.txt"), "{errors}");
        #[cfg(unix)]
        assert!(errors.contains("link.txt"), "{errors}");
        let _ = std::fs::remove_dir_all(&local);
    }

    #[test]
    fn download_tree_skips_unsafe_symlink_duplicate_and_existing() {
        let local = tree_tempdir("download");
        std::fs::write(local.join("a.txt"), b"mine").unwrap();

        let mut fake = FakeTree::default();
        fake.dir("Photos");
        fake.file("Photos/a.txt", b"theirs");
        fake.dir("Photos/sub");
        fake.file("Photos/sub/c.txt", b"gamma");
        fake.nodes
            .insert("Photos/link".to_string(), FakeNode::Link { is_dir: true });
        let row = |name: &str| RemoteEntry {
            name: name.to_string(),
            is_dir: false,
            is_symlink: false,
            size: 1,
            modified_unix: 0,
        };
        fake.extra_listing.insert(
            "Photos".to_string(),
            vec![row("../evil.txt"), row("x/y.txt"), row("a.txt")],
        );

        let report = download_tree(&mut fake, "Photos", &local, &mut |_, _| true).unwrap();
        assert_eq!(report.files_downloaded, 1);
        assert_eq!(report.dirs_existing, 1);
        assert_eq!(report.dirs_created, 1, "sub");
        assert_eq!(std::fs::read(local.join("sub/c.txt")).unwrap(), b"gamma");
        assert_eq!(
            std::fs::read(local.join("a.txt")).unwrap(),
            b"mine",
            "existing local file never overwritten"
        );
        assert!(!local.join("evil.txt").exists());
        assert!(!local.parent().unwrap().join("evil.txt").exists());
        let errors = report.errors.join("\n");
        for needle in [
            "unsafe name",
            "duplicate name",
            "symlink not followed",
            "already exists",
        ] {
            assert!(errors.contains(needle), "missing {needle:?} in {errors}");
        }
        let _ = std::fs::remove_dir_all(&local);
    }

    #[test]
    fn delete_tree_bottom_up_and_partial_stays_honest() {
        let mut fake = FakeTree::default();
        fake.dir("Photos");
        fake.file("Photos/a.txt", b"a");
        fake.dir("Photos/sub");
        fake.file("Photos/sub/b.txt", b"b");
        fake.dir("Photos/sub2");
        fake.file("Photos/sub2/c.txt", b"c");
        fake.nodes.insert(
            "Photos/linkdir".to_string(),
            FakeNode::Link { is_dir: true },
        );
        fake.fail_delete.insert("Photos/sub/b.txt".to_string());

        let report = delete_tree(&mut fake, "Photos", &mut |_, _| true).unwrap();
        assert_eq!(report.files_deleted, 3, "a.txt, c.txt, linkdir");
        assert_eq!(report.dirs_deleted, 1, "sub2 only");
        assert!(!fake.nodes.contains_key("Photos/a.txt"));
        assert!(!fake.nodes.contains_key("Photos/linkdir"));
        assert!(!fake.nodes.contains_key("Photos/sub2"));
        assert!(
            fake.nodes.contains_key("Photos/sub/b.txt"),
            "refused file stays"
        );
        assert!(fake.nodes.contains_key("Photos/sub"));
        assert!(fake.nodes.contains_key("Photos"));
        let errors = report.errors.join("\n");
        assert!(errors.contains("Photos/sub/b.txt"), "{errors}");
        assert!(errors.contains("Photos/sub: not removed"), "{errors}");
        assert!(errors.contains("Photos: not removed"), "{errors}");

        // The connection root is never a recursive-delete target.
        assert!(delete_tree(&mut fake, "", &mut |_, _| true).is_err());
        assert!(delete_tree(&mut fake, "/", &mut |_, _| true).is_err());
        assert!(delete_tree(&mut fake, "..", &mut |_, _| true).is_err());
    }

    #[test]
    fn tree_walk_validation_and_symlink_mapping() {
        let local = tree_tempdir("validate");
        let file = local.join("plain.txt");
        std::fs::write(&file, b"x").unwrap();
        let mut fake = FakeTree::default();
        assert!(upload_tree(&mut fake, "Photos", &file, false, &mut |_, _| true).is_err());
        assert!(download_tree(&mut fake, "Photos", &file, &mut |_, _| true).is_err());
        assert!(upload_tree(&mut fake, "", &local, false, &mut |_, _| true).is_err());
        let _ = std::fs::remove_dir_all(&local);

        // Symlink flags reach the walker from every protocol that
        // reports them.
        let sftp = vec![SftpEntry {
            name: "link".into(),
            attrs: crabby_core::sftp::SftpAttrs {
                permissions: Some(0o120777),
                ..Default::default()
            },
        }];
        assert!(sftp_to_remote(&sftp)[0].is_symlink);
        let smb = vec![SmbDirEntry {
            name: "junction".into(),
            is_dir: true,
            size: 0,
            allocation_size: 0,
            file_attributes: 0x10 | 0x400,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            change_time: 0,
            file_index: 0,
            file_id: None,
        }];
        assert!(smb_to_remote(&smb)[0].is_symlink);
    }

    #[test]
    fn tree_walks_cancel_between_items() {
        // Upload: cancel after the first item; the rest never
        // reach the fake server and the report says cancelled.
        let local = tree_tempdir("cancel-upload");
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(local.join(name), b"x").unwrap();
        }
        let mut fake = FakeTree::default();
        let mut calls = 0;
        let report = upload_tree(&mut fake, "Photos", &local, false, &mut |_, _| {
            calls += 1;
            calls <= 1
        })
        .unwrap();
        assert!(report.cancelled);
        assert!(report.files_uploaded < 3, "{report:?}");
        let _ = std::fs::remove_dir_all(&local);

        // Download: cancel immediately; no files written.
        let local = tree_tempdir("cancel-download");
        let mut fake = FakeTree::default();
        fake.dir("Photos");
        fake.file("Photos/a.txt", b"alpha");
        fake.file("Photos/b.txt", b"beta");
        let report = download_tree(&mut fake, "Photos", &local, &mut |_, _| false).unwrap();
        assert!(report.cancelled);
        assert_eq!(report.files_downloaded, 0);
        assert!(!local.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(&local);

        // Delete: cancel after one file; parents and remaining
        // contents stay, never claimed deleted.
        let mut fake = FakeTree::default();
        fake.dir("Photos");
        fake.file("Photos/a.txt", b"alpha");
        fake.file("Photos/b.txt", b"beta");
        let mut calls = 0;
        let report = delete_tree(&mut fake, "Photos", &mut |_, _| {
            calls += 1;
            calls <= 1
        })
        .unwrap();
        assert!(report.cancelled);
        assert_eq!(report.dirs_deleted, 0);
        assert!(fake.nodes.contains_key("Photos"));
    }

    #[test]
    fn connect_error_classification_is_typed() {
        let refused = NetError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert_eq!(classify_net(&refused), (false, true));
        let ftp_auth = NetError::Ftp {
            code: 530,
            message: "login incorrect".into(),
        };
        assert_eq!(classify_net(&ftp_auth), (true, false));
        let http_auth = NetError::Http {
            status: 401,
            reason: "Unauthorized".into(),
        };
        assert_eq!(classify_net(&http_auth), (true, false));
        assert_eq!(
            classify_sftp(&SftpError::Auth("password".into())),
            (true, false)
        );
        assert_eq!(
            classify_smb(&crabby_core::smb::SmbError::Status(
                crabby_core::smb::STATUS_LOGON_FAILURE
            )),
            (true, false)
        );
        // Distinct user-facing wording per outcome.
        let unreachable = ConnectError::Unreachable("refused".into()).message();
        let auth = ConnectError::AuthRefused("denied".into()).message();
        assert_ne!(unreachable, auth);
        assert!(unreachable.contains("refused"));
        assert!(auth.contains("denied"));
    }

    fn poll_network_until_done(app: &mut App) {
        let started = Instant::now();
        while app.network.job.is_some() {
            app.poll_network_job();
            assert!(started.elapsed() < Duration::from_secs(30), "worker hung");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn network_connect_unreachable_reports_typed_failure() {
        // Closed loopback port: connect job fails as
        // unreachable, dialog keeps the error for retry.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut app = App::new();
        app.open_network_dialog(None);
        let conn = SavedConnection {
            name: "closed".into(),
            protocol: Protocol::Ftp,
            url: format!("ftp://127.0.0.1:{port}/"),
            username: String::new(),
        };
        app.start_network_connect(conn, "secret".into(), false, true, true);
        assert!(app.network.job.is_some(), "progress dialog up");
        // Modal gating while the worker runs.
        assert!(app.network_job_key(Key::Enter));
        assert!(app.network_job_click(2.0, 2.0, 1280.0, 820.0));
        assert!(app.network_job_text());
        poll_network_until_done(&mut app);
        assert!(app.network.session.is_none());
        let dlg = app.network.dialog.as_ref().expect("dialog kept");
        assert!(
            dlg.error.contains("unreachable") || dlg.error.contains("refused"),
            "{}",
            dlg.error
        );
        assert!(!dlg.error.contains("secret"), "password never in errors");
    }

    #[test]
    fn network_session_ops_and_delete_confirmation() {
        let mut app = App::new();
        app.seed_network_ftp_scene();
        assert!(app.network.session.is_some(), "mock FTP session");
        // Browse into Photos on the worker; listing returns.
        let idx = app
            .network
            .session
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .position(|e| e.name == "Photos")
            .unwrap();
        app.network_open_entry(idx);
        assert!(app.network.job.is_some());
        assert!(app.network.session.is_none(), "session on worker");
        assert!(app.network_listing_active(), "snapshot behind dialog");
        poll_network_until_done(&mut app);
        let session = app.network.session.as_ref().expect("session back");
        assert_eq!(session.dir, "Photos");
        // Delete is confirmation-gated: Esc cancels, nothing sent.
        // A file, not the folder: the mock answers every listing
        // with the same tree, so a recursive folder delete would
        // walk the mock until the entry budget; recursive delete
        // cancel is covered by the core mock test instead.
        if let Some(s) = &mut app.network.session {
            s.selected = s.entries.iter().position(|e| e.name == "notes.txt");
        }
        app.network_delete_selected();
        assert!(app.network.confirm_delete.is_some());
        assert!(app.network.job.is_none());
        app.network_key(Key::Escape, Modifiers::NONE);
        assert!(app.network.confirm_delete.is_none());
        // Confirm: worker runs, mock refuses (502), honest status.
        app.network_delete_selected();
        app.network_key(Key::Enter, Modifiers::NONE);
        assert!(app.network.job.is_some());
        poll_network_until_done(&mut app);
        let session = app.network.session.as_ref().expect("session back");
        assert!(
            session.status.contains("Delete failed") || session.status.contains("502"),
            "{}",
            session.status
        );
    }

    #[test]
    fn http_date_parsing() {
        assert_eq!(parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT"), 1445412480);
        assert_eq!(parse_http_date("garbage"), 0);
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), 0);
    }
}
