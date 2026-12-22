//! Real download handling: decide render vs download for a
//! navigation response, name the file safely, and write it
//! atomically into the downloads directory.
//!
//! Decision rules (mirroring mainstream browsers, honestly
//! scoped to what this engine can render):
//! - `Content-Disposition: attachment` always downloads, with
//!   `filename*` (RFC 5987) preferred over `filename`.
//! - A link `download` attribute downloads (same-origin or
//!   blob/data in real browsers; here any http/https/file/data
//!   navigation the shell already fetched, with the attribute
//!   value as the suggested name when present).
//! - Content types the engine cannot render (anything that is
//!   not HTML, plain text, or an image it can show) download
//!   instead of being shown as lossy text. PDF downloads: the
//!   browser has no PDF viewer surface yet, so saving the file
//!   is the honest behavior (Crabby PDF can open it).
//! - HTML and text/plain render as before.
//!
//! Leap-18 adds the streaming writer ([`PartDownload`]):
//! bodies arrive in chunks and append to a stable `.part`
//! file, a held `.part` resumes at its exact offset after a
//! [`RangeVerdict`] check (206 appends, 200 restarts by
//! truncation, anything else keeps the held bytes), and
//! publish verifies size + SHA-256 before the no-clobber
//! rename. The engine fetch above this layer is still
//! whole-body synchronous (labeled in GAPS); the write /
//! resume / verify layer no longer needs the body in memory
//! as one buffer and never splices two versions.
//!
//! Writes are atomic: bytes go to `<name>.part`, fsync, then
//! rename to a collision-free final name (`name (2).ext`).
//! A failed write removes the `.part` file. Executable-looking
//! names are kept as-is (renaming would be a lie) but flagged
//! via [`is_executable_name`] so the UI can warn; nothing is
//! ever executed.

use std::path::{Path, PathBuf};

use crate::library::{filename_from_url, sanitize_filename};

/// Why a response became a download (shown in the UI/status).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadReason {
    Attachment,
    DownloadAttribute,
    UnrenderableType,
}

impl DownloadReason {
    pub fn label(self) -> &'static str {
        match self {
            DownloadReason::Attachment => "server sent it as an attachment",
            DownloadReason::DownloadAttribute => "link asked to download",
            DownloadReason::UnrenderableType => "type the browser cannot display",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavigationDisposition {
    Render,
    Download {
        filename: String,
        reason: DownloadReason,
    },
}

/// Content types rendered in-page. Top-level images render
/// as an image page in the shell (own decoders via `<img>`).
fn is_renderable(mime: &str) -> bool {
    matches!(
        mime,
        "text/html"
            | "application/xhtml+xml"
            | "text/plain"
            | "text/markdown"
            | "image/svg+xml"
            | "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/bmp"
    )
}

/// Split a header value on `;` respecting quoted strings.
fn split_params(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            '\\' if in_quotes => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            ';' if !in_quotes => {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        v.to_string()
    }
}

/// RFC 5987 `filename*=UTF-8''percent-encoded` decoding.
/// Only UTF-8 (and unlabeled) charsets are honored; other
/// charsets return None so the plain `filename` wins.
fn decode_rfc5987(value: &str) -> Option<String> {
    let mut parts = value.splitn(3, '\'');
    let charset = parts.next()?;
    let _language = parts.next()?;
    let encoded = parts.next()?;
    if !charset.eq_ignore_ascii_case("utf-8") && !charset.is_empty() {
        return None;
    }
    let bytes = percent_decode_bytes(encoded);
    String::from_utf8(bytes).ok()
}

fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // Byte-based: slicing the &str here panics when the
            // two bytes after '%' split a multi-byte char.
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let v = hi * 16 + lo;
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Parse `Content-Disposition`. Returns (is_attachment,
/// suggested filename).
pub fn parse_content_disposition(value: &str) -> (bool, Option<String>) {
    let parts = split_params(value);
    let Some(first) = parts.first() else {
        return (false, None);
    };
    let is_attachment = first.eq_ignore_ascii_case("attachment");
    let mut filename = None;
    let mut filename_star = None;
    let mut seen_filename = false;
    let mut seen_filename_star = false;
    for part in &parts[1..] {
        if let Some((name, raw)) = part.split_once('=') {
            // First occurrence wins: a duplicate parameter
            // must not swap the suggested name.
            match name.trim().to_ascii_lowercase().as_str() {
                "filename" if !seen_filename => {
                    seen_filename = true;
                    filename = Some(unquote(raw));
                }
                "filename*" if !seen_filename_star => {
                    seen_filename_star = true;
                    filename_star = decode_rfc5987(&unquote(raw));
                }
                _ => {}
            }
        }
    }
    (is_attachment, filename_star.or(filename))
}

/// Decide render vs download for one fetched navigation.
/// `download_attr` is `Some(name)` when the clicked link had a
/// `download` attribute (name may be empty).
pub fn decide(
    final_url: &str,
    content_type: &str,
    headers: &[(String, String)],
    download_attr: Option<&str>,
) -> NavigationDisposition {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    // Multiple Content-Disposition headers: an attachment in
    // any of them wins (a first inline header must not mask a
    // later attachment, or vice versa by header order games).
    let disposition = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-disposition"))
        .map(|(_, value)| parse_content_disposition(value))
        .reduce(|acc, next| if acc.0 { acc } else { next });
    if let Some((true, suggested)) = &disposition {
        let filename = suggested
            .as_deref()
            .map(sanitize_filename)
            .filter(|n| n != "download")
            .unwrap_or_else(|| filename_from_url(final_url));
        return NavigationDisposition::Download {
            filename: ensure_extension(filename, &mime),
            reason: DownloadReason::Attachment,
        };
    }
    if let Some(attr) = download_attr {
        let filename = if attr.trim().is_empty() {
            disposition
                .and_then(|(_, suggested)| suggested)
                .map(|n| sanitize_filename(&n))
                .filter(|n| n != "download")
                .unwrap_or_else(|| filename_from_url(final_url))
        } else {
            sanitize_filename(attr)
        };
        return NavigationDisposition::Download {
            filename: ensure_extension(filename, &mime),
            reason: DownloadReason::DownloadAttribute,
        };
    }
    if !mime.is_empty() && !is_renderable(&mime) {
        let filename = disposition
            .and_then(|(_, suggested)| suggested)
            .map(|n| sanitize_filename(&n))
            .filter(|n| n != "download")
            .unwrap_or_else(|| filename_from_url(final_url));
        return NavigationDisposition::Download {
            filename: ensure_extension(filename, &mime),
            reason: DownloadReason::UnrenderableType,
        };
    }
    NavigationDisposition::Render
}

/// Add a plausible extension when the suggested name has none
/// and the MIME type maps to a well-known one. Never replaces
/// an existing extension (the server's name wins).
fn ensure_extension(filename: String, mime: &str) -> String {
    let has_ext = filename
        .rsplit('.')
        .next()
        .map(|ext| ext.len() >= 1 && ext.len() <= 10 && filename.contains('.'))
        .unwrap_or(false)
        && !filename.ends_with('.');
    if has_ext {
        return filename;
    }
    let ext = match mime {
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "application/gzip" | "application/x-gzip" => "gz",
        "application/x-tar" => "tar",
        "application/json" => "json",
        "text/csv" => "csv",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "audio/mpeg" => "mp3",
        "video/mp4" => "mp4",
        _ => return filename,
    };
    format!("{}.{}", filename.trim_end_matches('.'), ext)
}

/// Names that can execute on some platform. The UI warns;
/// the file is still saved under its real name.
pub fn is_executable_name(filename: &str) -> bool {
    // Windows strips trailing dots/spaces and treats
    // name:stream as an alternate data stream, so
    // "setup.exe.", "setup.exe " and "setup.exe::$DATA" all
    // name the executable: judge the name Windows would use.
    let lower = filename.to_ascii_lowercase();
    let lower = lower.trim_end_matches(['.', ' ']);
    let lower = lower.split(':').next().unwrap_or(lower);
    let lower = lower.trim_end_matches(['.', ' ']).to_string();
    let ext = lower.rsplit('.').next().unwrap_or("");
    if matches!(
        ext,
        "exe"
            | "msi"
            | "bat"
            | "cmd"
            | "com"
            | "scr"
            | "ps1"
            | "psm1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "cpl"
            | "msc"
            | "reg"
            | "lnk"
            | "url"
            | "scf"
            | "pif"
            | "gadget"
            | "jar"
            | "app"
            | "dmg"
            | "pkg"
            | "deb"
            | "rpm"
            | "sh"
            | "bash"
            | "zsh"
            | "run"
            | "bin"
            | "elf"
            | "so"
            | "dll"
            | "sys"
            | "ocx"
            | "inf"
            | "ins"
            | "isp"
            | "lib"
            | "mde"
            | "msp"
            | "nsh"
            | "sct"
            | "shb"
            | "vb"
            | "vxd"
            | "wsc"
            | "workflow"
            | "action"
            | "command"
            | "terminal"
    ) {
        return true;
    }
    // Double-extension spoof (invoice.pdf.exe handled above;
    // invoice.exe.pdf is not executable but is dressed to look
    // like one kind while reading as another): warn when an
    // executable extension hides mid-name before a document one.
    let parts: Vec<&str> = lower.split('.').collect();
    parts.len() > 2
        && parts[1..parts.len() - 1].iter().any(|p| {
            matches!(
                *p,
                "exe" | "scr" | "bat" | "cmd" | "ps1" | "vbs" | "jar" | "msi" | "hta" | "lnk"
            )
        })
}

/// Hard cap enforced at save time as defense in depth: callers
/// cap fetches at 32 MiB, and the writer refuses more rather
/// than filling the disk if a caller forgets.
pub const MAX_SAVE_BYTES: usize = 32 * 1024 * 1024;

/// The user's downloads directory: `$HOME/Downloads` (created
/// by [`save_download`] when missing), falling back to the
/// profile directory, then the current directory. `override_dir`
/// (tests, `--render` QA) wins when given.
pub fn downloads_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir.to_path_buf();
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Downloads");
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        return PathBuf::from(profile).join("Downloads");
    }
    PathBuf::from(".")
}

/// Collision-free path inside `dir` for `filename`:
/// `name.ext`, then `name (2).ext`, `name (3).ext`, ...
pub fn unique_path(dir: &Path, filename: &str) -> PathBuf {
    // symlink_metadata, not exists(): a dangling symlink at
    // the candidate name must count as taken, otherwise
    // save_download retries the same name forever (hard_link
    // rightly refuses to publish over it).
    let candidate = dir.join(filename);
    if std::fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), format!(".{ext}")),
        _ => (filename.to_string(), String::new()),
    };
    for n in 2..10_000 {
        let candidate = dir.join(format!("{stem} ({n}){ext}"));
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    dir.join(format!("{stem} (many){ext}"))
}

/// Write `bytes` to `dir/filename` atomically (`.part` +
/// fsync + rename, collision-free final name). Returns the
/// final path. On failure the `.part` file is removed.
pub fn save_download(dir: &Path, filename: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    if bytes.len() > MAX_SAVE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "download exceeds the 32 MiB save limit; nothing was saved",
        ));
    }
    std::fs::create_dir_all(dir)?;
    let clean = sanitize_filename(filename);
    // No-clobber: the .part file is created with create_new
    // (a planted symlink at the .part path is never followed)
    // and published with hard_link, which fails instead of
    // overwriting if the final name appeared meanwhile.
    for attempt in 0..100 {
        let final_path = unique_path(dir, &clean);
        let part_path = final_path.with_extension(match final_path.extension() {
            Some(ext) => format!("{}.part{}", ext.to_string_lossy(), attempt),
            None => format!("part{attempt}"),
        });
        let write = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            match std::fs::hard_link(&part_path, &final_path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&part_path);
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
                // Filesystem without hard links: rename, but
                // only onto a name that still does not exist
                // (symlink_metadata sees dangling links too).
                Err(_) if std::fs::symlink_metadata(&final_path).is_err() => {
                    std::fs::rename(&part_path, &final_path)
                }
                Err(e) => Err(e),
            }
        })();
        match write {
            Ok(()) => return Ok(final_path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&part_path);
                continue;
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part_path);
                return Err(e);
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not find a free download filename",
    ))
}

/// Stable `.part` path for a download target: the same name
/// across attempts, so a later resume finds the held bytes.
/// (`save_download` uses attempt-suffixed parts because it
/// never resumes; the streaming writer must not.)
pub fn part_path_for(dir: &Path, filename: &str) -> PathBuf {
    let clean = sanitize_filename(filename);
    dir.join(format!("{clean}.part"))
}

/// Streaming download writer (Leap-18). One instance owns
/// one `.part` file: chunks append at the held offset, the
/// cap is enforced per chunk, and [`Self::finish`] verifies
/// size + SHA-256 (streaming read) before publishing under a
/// collision-free final name. Dropping without finishing
/// keeps the `.part` for resume; [`Self::discard`] removes
/// it. A planted symlink at the part path is never followed.
pub struct PartDownload {
    dir: PathBuf,
    filename: String,
    part_path: PathBuf,
    file: std::fs::File,
    held: u64,
    cap: u64,
}

impl PartDownload {
    /// Start fresh: any stale `.part` for this name is
    /// removed first (a fresh download must not inherit
    /// bytes from an unrelated earlier attempt).
    pub fn begin(dir: &Path, filename: &str) -> std::io::Result<PartDownload> {
        std::fs::create_dir_all(dir)?;
        let part_path = part_path_for(dir, filename);
        if let Ok(meta) = std::fs::symlink_metadata(&part_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to write through a non-regular .part path",
                ));
            }
            std::fs::remove_file(&part_path)?;
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)?;
        Ok(PartDownload {
            dir: dir.to_path_buf(),
            filename: sanitize_filename(filename),
            part_path,
            file,
            held: 0,
            cap: MAX_SAVE_BYTES as u64,
        })
    }

    /// Resume a held `.part`. `expected_held` is what the
    /// downloads model recorded; the file on disk is the
    /// truth. Returns the writer and the on-disk held count.
    /// A size mismatch is reported (not silently trusted):
    /// the caller re-plans Range from the returned offset.
    /// No part file yet = begin fresh at offset 0.
    pub fn resume(
        dir: &Path,
        filename: &str,
        expected_held: u64,
    ) -> std::io::Result<(PartDownload, ResumeState)> {
        std::fs::create_dir_all(dir)?;
        let part_path = part_path_for(dir, filename);
        let meta = match std::fs::symlink_metadata(&part_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Self::begin(dir, filename)?, ResumeState::Fresh));
            }
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to resume through a non-regular .part path",
            ));
        }
        let on_disk = meta.len();
        if on_disk > MAX_SAVE_BYTES as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "held .part exceeds the save limit; discard it",
            ));
        }
        use std::io::{Seek, SeekFrom};
        let mut file = std::fs::OpenOptions::new().write(true).open(&part_path)?;
        file.seek(SeekFrom::End(0))?;
        let state = if on_disk == expected_held && on_disk > 0 {
            ResumeState::Resumed { held: on_disk }
        } else if on_disk == 0 {
            ResumeState::Fresh
        } else {
            ResumeState::SizeMismatch {
                recorded: expected_held,
                on_disk,
            }
        };
        Ok((
            PartDownload {
                dir: dir.to_path_buf(),
                filename: sanitize_filename(filename),
                part_path,
                file,
                held: on_disk,
                cap: MAX_SAVE_BYTES as u64,
            },
            state,
        ))
    }

    pub fn held(&self) -> u64 {
        self.held
    }

    pub fn part_path(&self) -> &Path {
        &self.part_path
    }

    /// Append one chunk. Refuses (writing nothing) when the
    /// chunk would cross the save cap, so a hostile or
    /// endless body cannot fill the disk mid-stream.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<u64> {
        use std::io::Write;
        if self.held.saturating_add(chunk.len() as u64) > self.cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "download exceeds the 32 MiB save limit; held bytes kept",
            ));
        }
        self.file.write_all(chunk)?;
        self.held += chunk.len() as u64;
        Ok(self.held)
    }

    /// Apply the resume-response verdict before streaming
    /// the new body: Append keeps held bytes, RestartFromBody
    /// truncates to zero (the 200 body replaces, never
    /// splices), Reject errors and keeps everything for a
    /// later attempt.
    pub fn apply_verdict(&mut self, verdict: RangeVerdict) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom};
        match verdict {
            RangeVerdict::Append => Ok(()),
            RangeVerdict::RestartFromBody => {
                self.file.set_len(0)?;
                self.file.seek(SeekFrom::Start(0))?;
                self.held = 0;
                Ok(())
            }
            RangeVerdict::Reject => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "resume response rejected; held bytes kept for retry",
            )),
        }
    }

    /// Verify and publish: fsync, check the held size (and
    /// SHA-256 when pinned) by streaming the part back, then
    /// no-clobber publish like [`save_download`]. On a
    /// verification failure the `.part` is kept and the
    /// error says why -- nothing is renamed into place.
    pub fn finish(
        self,
        expected_total: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> std::io::Result<(PathBuf, String)> {
        use std::io::Read;
        self.file.sync_all()?;
        drop(self.file);
        if let Some(total) = expected_total {
            if total != self.held {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "download size mismatch: held {} of {total} bytes; .part kept",
                        self.held
                    ),
                ));
            }
        }
        // Streaming hash: bounded reads into the incremental
        // hasher, never whole-file in memory.
        let mut hasher = foundation::crypto::Sha256::new();
        let mut hashed: u64 = 0;
        {
            let mut file = std::fs::File::open(&self.part_path)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hashed += n as u64;
                if hashed > self.cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "held .part grew past the save limit; not published",
                    ));
                }
                hasher.update(&buf[..n]);
            }
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if let Some(want) = expected_sha256 {
            if !digest.eq_ignore_ascii_case(want) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "download SHA-256 mismatch; .part kept, nothing published",
                ));
            }
        }
        for _ in 0..100 {
            let final_path = unique_path(&self.dir, &self.filename);
            match std::fs::hard_link(&self.part_path, &final_path) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&self.part_path);
                    return Ok((final_path, digest));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) if std::fs::symlink_metadata(&final_path).is_err() => {
                    std::fs::rename(&self.part_path, &final_path)?;
                    return Ok((final_path, digest));
                }
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not find a free download filename",
        ))
    }

    /// Abandon: close and remove the `.part`.
    pub fn discard(self) {
        let path = self.part_path.clone();
        drop(self.file);
        let _ = std::fs::remove_file(path);
    }
}

/// What [`PartDownload::resume`] found on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeState {
    /// No held bytes; stream from byte 0.
    Fresh,
    /// Held bytes match the model; Range from `held`.
    Resumed { held: u64 },
    /// Disk and model disagree; re-plan from `on_disk`
    /// (never append at the recorded offset blindly).
    SizeMismatch { recorded: u64, on_disk: u64 },
}

/// SHA-256 of `bytes` as lowercase hex (audited RustCrypto
/// via foundation; no new dependency).
pub fn sha256_hex(bytes: &[u8]) -> String {
    foundation::crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// (ETag, Last-Modified) from response headers, cleaned for
/// storage / If-Range. First occurrence wins; duplicates are
/// a server bug and must not let a later header swap the
/// validator the held bytes belong to.
pub fn validators_from_headers(headers: &[(String, String)]) -> (Option<String>, Option<String>) {
    let mut etag = None;
    let mut last_modified = None;
    let mut seen_etag = false;
    let mut seen_last_modified = false;
    for (name, value) in headers {
        // First occurrence wins even when it cleans to
        // nothing: a later duplicate must not swap in a
        // validator the held bytes do not belong to.
        if !seen_etag && name.eq_ignore_ascii_case("etag") {
            seen_etag = true;
            etag = crate::library::clean_validator(Some(value));
        } else if !seen_last_modified && name.eq_ignore_ascii_case("last-modified") {
            seen_last_modified = true;
            last_modified = crate::library::clean_validator(Some(value));
        }
    }
    (etag, last_modified)
}

/// Parsed `Content-Range: bytes <start>-<end>/<total|*>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    pub start: u64,
    pub end: u64,
    pub total: Option<u64>,
}

pub fn parse_content_range(value: &str) -> Option<ContentRange> {
    // Exact grammar: canonical decimal numbers (no sign, no
    // leading zeros) and no interior padding repaired into a
    // range the server did not quite send.
    fn canonical_u64(s: &str) -> Option<u64> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse().ok()
    }
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start = canonical_u64(start)?;
    let end = canonical_u64(end)?;
    if end < start {
        return None;
    }
    let total = match total {
        "*" => None,
        n => Some(canonical_u64(n)?),
    };
    if let Some(total) = total {
        if end >= total {
            return None;
        }
    }
    Some(ContentRange { start, end, total })
}

/// Verdict on a resume response before any byte is appended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeVerdict {
    /// 206 starting exactly at the held offset with a
    /// consistent total: append.
    Append,
    /// Server ignored Range/If-Range (200) or the range does
    /// not line up: discard held bytes and take this body
    /// from byte 0. Appending would splice two versions.
    RestartFromBody,
    /// Unusable answer (416, malformed 206, error status):
    /// keep held bytes, fail this attempt.
    Reject,
}

pub fn range_verdict(
    status: u16,
    headers: &[(String, String)],
    held_bytes: u64,
    known_total: Option<u64>,
) -> RangeVerdict {
    match status {
        200 => RangeVerdict::RestartFromBody,
        206 => {
            // Exactly one Content-Range: duplicates are
            // ambiguous even when one of them lines up, and
            // appending on an ambiguous answer can splice
            // two versions.
            let mut ranges = headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("content-range"));
            let Some((_, value)) = ranges.next() else {
                return RangeVerdict::Reject;
            };
            if ranges.next().is_some() {
                return RangeVerdict::Reject;
            }
            let Some(cr) = parse_content_range(value) else {
                return RangeVerdict::Reject;
            };
            if cr.start != held_bytes {
                return RangeVerdict::Reject;
            }
            if let (Some(cr_total), Some(total)) = (cr.total, known_total) {
                if cr_total != total {
                    // Resource changed size under the same
                    // validator claim: do not splice.
                    return RangeVerdict::Reject;
                }
            }
            RangeVerdict::Append
        }
        _ => RangeVerdict::Reject,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn attachment_with_filename_star_wins() {
        let h = headers(&[(
            "content-disposition",
            "attachment; filename=\"fallback.pdf\"; filename*=UTF-8''report%20final.pdf",
        )]);
        assert_eq!(
            decide("https://x.example/dl?id=1", "application/pdf", &h, None),
            NavigationDisposition::Download {
                filename: "report final.pdf".into(),
                reason: DownloadReason::Attachment,
            }
        );
    }

    #[test]
    fn attachment_filename_is_sanitized() {
        let h = headers(&[(
            "Content-Disposition",
            "attachment; filename=\"../../evil.sh\"",
        )]);
        match decide("https://x.example/", "application/octet-stream", &h, None) {
            NavigationDisposition::Download { filename, .. } => {
                assert!(!filename.contains('/'));
                assert!(is_executable_name(&filename));
            }
            other => panic!("expected download, got {other:?}"),
        }
    }

    #[test]
    fn renderable_types_render_unrenderable_download() {
        assert_eq!(
            decide("https://x.example/", "text/html; charset=utf-8", &[], None),
            NavigationDisposition::Render
        );
        assert_eq!(
            decide("https://x.example/a.txt", "text/plain", &[], None),
            NavigationDisposition::Render
        );
        match decide("https://x.example/a", "application/pdf", &[], None) {
            NavigationDisposition::Download { filename, reason } => {
                assert_eq!(filename, "a.pdf");
                assert_eq!(reason, DownloadReason::UnrenderableType);
            }
            other => panic!("expected download, got {other:?}"),
        }
    }

    #[test]
    fn download_attribute_forces_and_names() {
        match decide(
            "https://x.example/page.html",
            "text/html",
            &[],
            Some("saved-page"),
        ) {
            NavigationDisposition::Download { filename, reason } => {
                assert_eq!(filename, "saved-page");
                assert_eq!(reason, DownloadReason::DownloadAttribute);
            }
            other => panic!("expected download, got {other:?}"),
        }
        match decide("https://x.example/f.zip", "application/zip", &[], Some("")) {
            NavigationDisposition::Download { filename, .. } => {
                assert_eq!(filename, "f.zip")
            }
            other => panic!("expected download, got {other:?}"),
        }
    }

    #[test]
    fn inline_disposition_still_renders_html() {
        let h = headers(&[("content-disposition", "inline; filename=\"p.html\"")]);
        assert_eq!(
            decide("https://x.example/p", "text/html", &h, None),
            NavigationDisposition::Render
        );
    }

    #[test]
    fn hostile_filename_star_does_not_panic() {
        // '%' followed by a multi-byte char used to slice the
        // header string mid-char and panic.
        let h = headers(&[(
            "content-disposition",
            "attachment; filename*=UTF-8''%a\u{e9}vil.pdf",
        )]);
        match decide("https://x.example/", "application/pdf", &h, None) {
            NavigationDisposition::Download { filename, .. } => {
                assert!(filename.ends_with(".pdf"), "{filename}");
            }
            other => panic!("expected download, got {other:?}"),
        }
    }

    #[test]
    fn save_download_atomic_and_collision_free() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-download-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let first = save_download(&dir, "report.pdf", b"one").unwrap();
        let second = save_download(&dir, "report.pdf", b"two!").unwrap();
        assert_eq!(first.file_name().unwrap(), "report.pdf");
        assert_eq!(second.file_name().unwrap(), "report (2).pdf");
        assert_eq!(std::fs::read(&first).unwrap(), b"one");
        assert_eq!(std::fs::read(&second).unwrap(), b"two!");
        // No .part leftovers.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".part")), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_download_never_follows_planted_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-download-symlink-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        // Planted symlink at the final name and at the .part
        // name: neither target may be overwritten, and the
        // download lands under a collision-free name.
        std::os::unix::fs::symlink(&victim, dir.join("report.pdf")).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("report (2).pdf.part0")).unwrap();
        let saved = save_download(&dir, "report.pdf", b"downloaded").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(std::fs::read(&saved).unwrap(), b"downloaded");
        assert_ne!(saved, dir.join("report.pdf"));
        // Dangling symlink at the final name counts as taken
        // (regression: exists() said free, hard_link refused,
        // every retry picked the same name).
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling.txt")).unwrap();
        let saved = save_download(&dir, "dangling.txt", b"x").unwrap();
        assert_eq!(saved.file_name().unwrap(), "dangling (2).txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_download_long_and_traversal_names() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-download-names-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // >255-byte suggested name must save under a capped
        // name keeping the extension, not fail.
        let long = format!("{}.pdf", "a".repeat(300));
        let saved = save_download(&dir, &long, b"data").unwrap();
        let name = saved.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.len() <= 255, "{name}");
        assert!(name.ends_with(".pdf"), "{name}");
        assert_eq!(saved.parent().unwrap(), dir.as_path());
        // Traversal in the suggested name stays inside dir.
        let saved = save_download(&dir, "../../evil.sh", b"data").unwrap();
        assert_eq!(saved.parent().unwrap(), dir.as_path());
        assert!(!saved.file_name().unwrap().to_string_lossy().contains('/'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap2_download_safety() {
        assert!(is_executable_name("setup.hta"));
        assert!(is_executable_name("shortcut.lnk"));
        assert!(is_executable_name("invoice.exe.pdf"));
        assert!(!is_executable_name("invoice.pdf"));
        // Later attachment header wins over earlier inline.
        let h = headers(&[
            ("content-disposition", "inline"),
            ("content-disposition", "attachment; filename=\"a.zip\""),
        ]);
        assert!(
            matches!(decide("https://x.example/", "text/html", &h, None),
            NavigationDisposition::Download { filename, .. } if filename == "a.zip")
        );
        // Oversize save refused, nothing written.
        let dir =
            std::env::temp_dir().join(format!("crabby-browser-oversize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let big = vec![0u8; MAX_SAVE_BYTES + 1];
        assert!(save_download(&dir, "big.bin", &big).is_err());
        assert!(!dir.join("big.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap3_validators_range_and_digest() {
        // Known SHA-256 vector for "abc".
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let h = headers(&[
            ("ETag", "\"v1\""),
            ("etag", "\"v2\""),
            ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ]);
        let (etag, lm) = validators_from_headers(&h);
        assert_eq!(etag.as_deref(), Some("\"v1\""));
        assert_eq!(lm.as_deref(), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(
            parse_content_range("bytes 400-999/1000"),
            Some(ContentRange {
                start: 400,
                end: 999,
                total: Some(1000)
            })
        );
        assert_eq!(parse_content_range("bytes 900-100/1000"), None);
        assert_eq!(parse_content_range("bytes 0-1000/1000"), None);
        assert_eq!(parse_content_range("items 0-1/2"), None);
        let cr = headers(&[("content-range", "bytes 400-999/1000")]);
        assert_eq!(
            range_verdict(206, &cr, 400, Some(1000)),
            RangeVerdict::Append
        );
        // Wrong offset or changed total: never append.
        assert_eq!(
            range_verdict(206, &cr, 300, Some(1000)),
            RangeVerdict::Reject
        );
        assert_eq!(
            range_verdict(206, &cr, 400, Some(2000)),
            RangeVerdict::Reject
        );
        assert_eq!(
            range_verdict(206, &[], 400, Some(1000)),
            RangeVerdict::Reject
        );
        // 200 = range ignored: restart from this body.
        assert_eq!(
            range_verdict(200, &[], 400, Some(1000)),
            RangeVerdict::RestartFromBody
        );
        assert_eq!(
            range_verdict(416, &[], 400, Some(1000)),
            RangeVerdict::Reject
        );
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-browser-part-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn leap18_streaming_chunks_resume_and_publish() {
        let dir = temp_dir("resume");
        // First attempt: two chunks, then "crash" (drop).
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut part = PartDownload::begin(&dir, "file.bin").unwrap();
            part.write_chunk(&body[..80_000]).unwrap();
            part.write_chunk(&body[80_000..120_000]).unwrap();
            assert_eq!(part.held(), 120_000);
        }
        assert!(part_path_for(&dir, "file.bin").exists());
        // Resume: model agrees, 206 verdict appends the rest.
        let (mut part, state) = PartDownload::resume(&dir, "file.bin", 120_000).unwrap();
        assert_eq!(state, ResumeState::Resumed { held: 120_000 });
        part.apply_verdict(RangeVerdict::Append).unwrap();
        for chunk in body[120_000..].chunks(16_384) {
            part.write_chunk(chunk).unwrap();
        }
        let digest = sha256_hex(&body);
        let (path, got) = part.finish(Some(body.len() as u64), Some(&digest)).unwrap();
        assert_eq!(got, digest);
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert!(!part_path_for(&dir, "file.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap18_restart_verdict_truncates_reject_keeps() {
        let dir = temp_dir("verdict");
        let mut part = PartDownload::begin(&dir, "a.txt").unwrap();
        part.write_chunk(b"old version bytes").unwrap();
        // Reject: error, held bytes untouched.
        assert!(part.apply_verdict(RangeVerdict::Reject).is_err());
        assert_eq!(part.held(), 17);
        // 200 restart: truncate, then the new body alone.
        part.apply_verdict(RangeVerdict::RestartFromBody).unwrap();
        assert_eq!(part.held(), 0);
        part.write_chunk(b"new").unwrap();
        let (path, _) = part.finish(Some(3), None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leap18_mismatch_and_verify_failures_keep_part() {
        let dir = temp_dir("mismatch");
        {
            let mut part = PartDownload::begin(&dir, "b.bin").unwrap();
            part.write_chunk(b"12345").unwrap();
        }
        // Model recorded a different offset than disk.
        let (part, state) = PartDownload::resume(&dir, "b.bin", 999).unwrap();
        assert_eq!(
            state,
            ResumeState::SizeMismatch {
                recorded: 999,
                on_disk: 5
            }
        );
        // Wrong pinned digest: publish refused, part kept.
        assert!(part.finish(Some(5), Some(&"0".repeat(64))).is_err());
        assert!(part_path_for(&dir, "b.bin").exists());
        assert!(!dir.join("b.bin").exists());
        // Wrong total likewise.
        let (part, _) = PartDownload::resume(&dir, "b.bin", 5).unwrap();
        assert!(part.finish(Some(6), None).is_err());
        assert!(part_path_for(&dir, "b.bin").exists());
        // Discard removes it; resume then starts fresh.
        let (part, _) = PartDownload::resume(&dir, "b.bin", 5).unwrap();
        part.discard();
        let (_part, state) = PartDownload::resume(&dir, "b.bin", 5).unwrap();
        assert_eq!(state, ResumeState::Fresh);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn leap18_symlinked_part_is_never_followed() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"precious").unwrap();
        std::os::unix::fs::symlink(&target, part_path_for(&dir, "c.txt")).unwrap();
        assert!(PartDownload::begin(&dir, "c.txt").is_err());
        assert!(PartDownload::resume(&dir, "c.txt", 8).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0025_download_headers_hostile() {
        // Content-Range numbers are canonical: no sign, no
        // leading zeros, no interior padding repaired into a
        // range the server did not quite send.
        for bad in [
            "bytes 0400-0999/01000",
            "bytes +400-999/1000",
            "bytes 400 - 999 / 1000",
            "bytes\t400-999/1000",
            "bytes 400-999/+1000",
        ] {
            assert_eq!(parse_content_range(bad), None, "{bad:?}");
        }
        // Duplicate Content-Range headers are ambiguous even
        // when one of them lines up: never append on them.
        let dup = headers(&[
            ("content-range", "bytes 400-999/1000"),
            ("content-range", "bytes 0-999/1000"),
        ]);
        assert_eq!(
            range_verdict(206, &dup, 400, Some(1000)),
            RangeVerdict::Reject
        );
        // First validator occurrence wins even when it cleans
        // to nothing: a later header must not swap in the
        // validator the held bytes belong to.
        let h = headers(&[
            ("etag", "\u{202e}"),
            ("etag", "\"v2\""),
            ("last-modified", ""),
            ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ]);
        assert_eq!(validators_from_headers(&h), (None, None));
        // Duplicate filename parameters: the first wins, for
        // both the plain and RFC 5987 spellings.
        assert_eq!(
            parse_content_disposition(
                "attachment; filename=\"first.pdf\"; filename=\"second.pdf\""
            ),
            (true, Some("first.pdf".to_string()))
        );
        assert_eq!(
            parse_content_disposition(
                "attachment; filename*=UTF-8''first.pdf; filename*=UTF-8''second.pdf"
            ),
            (true, Some("first.pdf".to_string()))
        );
        // Windows strips trailing dots/spaces and treats
        // name:stream as an alternate data stream: the
        // executable warning must see through both.
        for name in [
            "setup.exe.",
            "setup.exe ",
            "setup.exe::$DATA",
            "setup.exe:foo",
        ] {
            assert!(is_executable_name(name), "{name}");
        }
        assert!(!is_executable_name("setup.pdf."));
    }
}
