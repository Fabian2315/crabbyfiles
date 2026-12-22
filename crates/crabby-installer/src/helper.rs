//! Privileged installer helper core (gate 1, implemented).
//!
//! `docs/DISTRO_HELPER.md` designed the helper: a small,
//! single-purpose binary that receives only a digest-sealed
//! manifest plus the user's typed confirmation, re-validates
//! everything itself, and only then may execute. This module is
//! that validation core, plus the request protocol, the
//! progress-event stream and the audit log. The binary front
//! end is `src/bin/crabby-installer-helper.rs`.
//!
//! The helper trusts nothing from the GUI: the manifest text is
//! parsed strictly (unknown or duplicate keys refuse, even with
//! a recomputed digest), the job list must match the helper's
//! own allowlist/order/destructive-flag table, partition
//! geometry and generated-file entries are re-checked, and the
//! target disk is re-probed and identity-matched at validation
//! time (device, model, size, removable flag, and the sealed
//! serial/WWN where the probe exposes one), with the probe
//! refusal rules re-applied.
//!
//! Security-review hardening (gate-blocking for any backend):
//! every scalar, partition device/geometry, mount/fs/role and
//! generated-file entry is checked against helper-side
//! allowlists, the probed target's boot-medium fact is checked
//! directly (never only via the probe's refusal list), counts
//! are capped, and the audit log is opened non-blocking,
//! no-follow, owner/mode/link-checked and synced.
//!
//! Honest limit: destructive execution is still refused. Gates
//! 3 (QEMU install test) and 5 (real hardware) are unmet and
//! this is a prototype build, so `--execute` enumerates those
//! gates and writes nothing. What gate 1 now has is the real
//! validation/IPC/audit/polkit surface the execution backend
//! will sit behind; the file-backed sandbox (`sandbox.rs`)
//! remains the only execution-shaped path.

use crate::manifest::{sha256_hex, verify_rendered, Refusal, MANIFEST_SCHEMA};
use crate::model::is_format_char;
use crate::probe::{ProbedDisk, TargetRefusal};
use std::path::Path;

/// Request protocol schema (the envelope, not the manifest).
pub const HELPER_SCHEMA: u32 = 1;
/// One manifest per invocation, bounded (design: 1 MiB).
pub const MAX_REQUEST_BYTES: usize = 1_048_576;
/// Install-target size floor from the design's refusal rules.
pub const MIN_DISK_GIB: u32 = 16;
/// Generated config files are small; anything larger is not a
/// file the config bundle produced.
const MAX_FILE_BYTES: u64 = 1_048_576;

fn refusal(code: &'static str, message: String) -> Refusal {
    Refusal { code, message }
}

/// The helper's own job table: module, destructive flag, in
/// the only order the helper will ever run them. A manifest
/// whose jobs disagree with this table refuses, however valid
/// its digest is.
pub const JOB_TABLE: &[(&str, bool)] = &[
    ("partition", true),
    ("luks", true),
    ("mount", false),
    ("unpackfs", false),
    ("machineid", false),
    ("fstab", false),
    ("locale", false),
    ("keyboard", false),
    ("users", false),
    ("displaymanager", false),
    ("grub", true),
    ("persistence", true),
    ("umount", false),
];

/// Jobs every install must contain, whatever the options.
/// This is the always-present set `model::build_plan` emits;
/// only `luks` (iff `encrypt_root`) and `persistence` (opt-in)
/// are conditional.
const REQUIRED_JOBS: &[&str] = &[
    "partition",
    "mount",
    "unpackfs",
    "machineid",
    "fstab",
    "locale",
    "keyboard",
    "users",
    "displaymanager",
    "grub",
    "umount",
];

/// DoS caps: a real plan is a handful of partitions, ~15
/// generated files and a few warnings. Anything past these
/// bounds is not a plan the config bundle produced.
const MAX_PARTITIONS: usize = 64;
const MAX_FILES: usize = 512;
const MAX_WARNINGS: usize = 64;
const MAX_WARNING_CHARS: usize = 512;
/// Refusal collection bound: parse errors abort once this
/// many refusals are collected, plus one truncation marker.
const MAX_REFUSALS: usize = 64;

fn cap_refusals(refusals: &mut Vec<Refusal>) {
    if refusals.len() > MAX_REFUSALS {
        refusals.truncate(MAX_REFUSALS);
        refusals.push(refusal(
            "refusals-truncated",
            format!("more than {MAX_REFUSALS} refusals; collection truncated"),
        ));
    }
}

// ---------- field validators (helper-side allowlists) ----------
//
// Shared with `helper_exec.rs`, which re-checks the same
// values before materialising anything. These are deliberately
// narrower than POSIX: only shapes the wizard/config bundle
// can legitimately produce pass.

/// Shared with the wizard: one reserved-name list
/// (`model::RESERVED_USERNAMES`, incl. `sudo`/`admin`/
/// `systemd-*`) so wizard and helper can never drift. The
/// helper re-checks every sealed username against it.
pub(crate) fn valid_username(u: &str) -> bool {
    crate::model::valid_username(u)
}

/// LDH labels (letters/digits/hyphen, no leading/trailing
/// hyphen), total length at most 63.
pub(crate) fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// IANA zone name: `UTC`, or 1-3 components of
/// `[A-Za-z0-9_+-]`, total at most 64 chars. No dots at all,
/// so no `..` traversal into the zoneinfo tree.
pub(crate) fn valid_timezone(tz: &str) -> bool {
    if tz == "UTC" {
        return true;
    }
    !tz.is_empty() && tz.len() <= 64 && {
        let parts: Vec<&str> = tz.split('/').collect();
        // Area/City[/Sub] only: a lone component ("America")
        // names a zoneinfo directory, not a zone file, and
        // would seal a broken etc/localtime symlink.
        (2..=3).contains(&parts.len())
            && parts.iter().all(|p| {
                p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
            })
    }
}

/// `^[a-z]{2,3}_[A-Z]{2}\.UTF-8$` or `C.UTF-8`.
pub(crate) fn valid_locale(locale: &str) -> bool {
    if locale == "C.UTF-8" {
        return true;
    }
    let Some((lang_region, charset)) = locale.split_once('.') else {
        return false;
    };
    if charset != "UTF-8" {
        return false;
    }
    let Some((lang, region)) = lang_region.split_once('_') else {
        return false;
    };
    (2..=3).contains(&lang.len())
        && lang.bytes().all(|b| b.is_ascii_lowercase())
        && region.len() == 2
        && region.bytes().all(|b| b.is_ascii_uppercase())
}

/// `^[a-z][a-z0-9_-]{0,15}$` (XKB layout codes: us, gb, ...).
pub(crate) fn valid_keyboard(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 16
        && code.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Exactly the labels `configgen::BootloaderKind::label` emits.
pub(crate) fn valid_bootloader(label: &str) -> bool {
    matches!(
        label,
        // BIOS/GPT is current; BIOS/MBR accepted for
        // manifests sealed before the bios_grub layout.
        "GRUB (UEFI)" | "GRUB (BIOS/GPT)" | "GRUB (BIOS/MBR)" | "systemd-boot (UEFI)"
    )
}

/// Probe-normalised serial/WWN form (see `probe`): printable
/// ASCII, trimmed, internal whitespace collapsed to single
/// spaces, at most 64 characters. Empty means "probe exposed
/// none" and is handled by the caller, not here.
pub(crate) fn valid_disk_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 64
        && serial.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !serial.starts_with(' ')
        && !serial.ends_with(' ')
        && !serial.contains("  ")
}

/// `^/dev/[A-Za-z0-9._-]+$`: one plain device node, no path
/// traversal, no trailing dot/space, basename not `.`/`..`.
pub(crate) fn valid_disk_device(device: &str) -> bool {
    let Some(base) = device.strip_prefix("/dev/") else {
        return false;
    };
    !base.is_empty()
        && device.len() <= 128
        && base != "."
        && base != ".."
        && !base.starts_with('.')
        && !base.ends_with('.')
        && !base.ends_with(' ')
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Mount points a plan may name. Exact strings only, so the
/// duplicate-mount check needs no canonicalisation.
pub(crate) fn valid_mount(mount: &str) -> bool {
    matches!(
        mount,
        "/" | "/boot"
            | "/boot/efi"
            | "/home"
            | "/var"
            | "/var/log"
            | "/tmp"
            | "/opt"
            | "/srv"
            | "/usr"
            | "/usr/local"
            | "swap"
            | "bios_grub"
    )
}

/// Filesystems a plan may name. The generator emits fat32,
/// ext4/btrfs (root/home) and swap; the rest are the other
/// Linux filesystems an existing-partition plan may reuse.
pub(crate) fn valid_fs(fs: &str) -> bool {
    matches!(
        fs,
        "fat32" | "vfat" | "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "swap" | "none"
    )
}

/// GPT role vocabulary from `configgen::DetailedPartition`.
pub(crate) fn valid_role(role: &str) -> bool {
    matches!(
        role,
        "esp" | "root" | "home" | "swap" | "luks" | "bios_grub"
    )
}

/// Partition number if `device` is a partition node of
/// `disk_device`: disks ending in a digit take a `p` separator
/// (`nvme0n1` -> `nvme0n1p2`, `mmcblk0` -> `mmcblk0p1`), others
/// append the number directly (`sda` -> `sda2`). Numbers start
/// at 1, have no leading zeros, and fit the GPT entry table.
pub(crate) fn partition_number(disk_device: &str, device: &str) -> Option<u64> {
    let rest = device.strip_prefix(disk_device)?;
    let digits = if disk_device
        .bytes()
        .last()
        .is_some_and(|b| b.is_ascii_digit())
    {
        rest.strip_prefix('p')?
    } else {
        rest
    };
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    (1..=128).contains(&n).then_some(n)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperRequest {
    pub typed_device: String,
    pub approved_digest: String,
    pub manifest_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPartition {
    pub device: String,
    pub mount: String,
    pub start_mib: Option<u64>,
    pub size_mib: u64,
    pub fs: String,
    pub role: String,
    pub format: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJob {
    pub module: String,
    pub destructive: bool,
    pub weight: u32,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    pub path: String,
    pub mode: String,
    pub bytes: u64,
    pub sha256_hex: String,
}

/// A manifest the helper parsed itself from sealed text. Field
/// for field the `InstallManifest` shape, but established by
/// the helper's strict parser, never inherited from the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedManifest {
    pub mode: String,
    pub disk_device: String,
    pub disk_model: String,
    /// Sealed target serial/WWN; empty = probe exposed none.
    pub disk_serial: String,
    pub disk_size_gib: u32,
    pub disk_removable: bool,
    pub disk_is_boot_medium: bool,
    pub locale: String,
    pub timezone: String,
    pub keyboard: String,
    pub username: String,
    pub hostname: String,
    pub admin: bool,
    pub autologin: bool,
    pub encrypt_root: bool,
    pub bootloader: String,
    pub destructive_jobs: usize,
    pub partitions: Vec<ParsedPartition>,
    pub jobs: Vec<ParsedJob>,
    pub files: Vec<ParsedFile>,
    pub warnings: Vec<String>,
    pub digest_hex: String,
}

/// Parse the request envelope. Strict: exact header, each key
/// once, manifest between markers, nothing after the end
/// marker. Secrets never travel in this protocol (design:
/// separate inherited fd when execution exists).
pub fn parse_request(text: &str) -> Result<HelperRequest, Vec<Refusal>> {
    let mut refusals = Vec::new();
    if text.len() > MAX_REQUEST_BYTES {
        return Err(vec![refusal(
            "request-oversized",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes; refusing whole"),
        )]);
    }
    let mut lines = text.lines();
    let header = format!("crabby-installer-helper-request schema={HELPER_SCHEMA}");
    if lines.next() != Some(header.as_str()) {
        refusals.push(refusal(
            "request-schema",
            format!("first line must be exactly {header:?}"),
        ));
    }
    let mut typed_device: Option<String> = None;
    let mut approved_digest: Option<String> = None;
    let mut manifest_lines: Vec<&str> = Vec::new();
    let mut in_manifest = false;
    let mut ended = false;
    for line in lines {
        if refusals.len() > MAX_REFUSALS {
            break;
        }
        if ended {
            // render_request ends at manifest_end + LF, which
            // lines() does not surface as an extra line: any
            // line here, blank included, is trailing content.
            refusals.push(refusal(
                "request-trailing",
                "content after manifest_end refuses".into(),
            ));
            continue;
        }
        if in_manifest {
            if line == "manifest_end" {
                ended = true;
            } else {
                manifest_lines.push(line);
            }
            continue;
        }
        match line.split_once('=') {
            Some(("typed_device", v)) if typed_device.is_none() && !v.is_empty() => {
                typed_device = Some(v.to_string());
            }
            Some(("approved_digest", v)) if approved_digest.is_none() && typed_device.is_some() => {
                approved_digest = Some(v.to_string());
            }
            // Envelope order is canonical: both binding fields
            // precede the manifest, so one request has exactly
            // one spelling.
            _ if line == "manifest_begin"
                && typed_device.is_some()
                && approved_digest.is_some() =>
            {
                in_manifest = true
            }
            _ => refusals.push(refusal(
                "request-unknown-line",
                format!("unknown or duplicate request line {line:?}"),
            )),
        }
    }
    if !ended {
        refusals.push(refusal(
            "request-truncated",
            "manifest_end marker missing".into(),
        ));
    }
    let (Some(typed_device), Some(approved_digest)) = (typed_device, approved_digest) else {
        refusals.push(refusal(
            "request-incomplete",
            "typed_device and approved_digest are both required".into(),
        ));
        cap_refusals(&mut refusals);
        return Err(refusals);
    };
    if typed_device.len() > 128 || typed_device.chars().any(|c| c.is_control()) {
        refusals.push(refusal(
            "typed-confirmation-malformed",
            "typed_device is over-long or contains control characters".into(),
        ));
    }
    if !is_hex64(&approved_digest) {
        refusals.push(refusal(
            "approved-digest-malformed",
            "approved_digest must be 64 lowercase hex characters".into(),
        ));
    }
    if refusals.is_empty() {
        Ok(HelperRequest {
            typed_device,
            approved_digest,
            manifest_text: manifest_lines.join("\n") + "\n",
        })
    } else {
        cap_refusals(&mut refusals);
        Err(refusals)
    }
}

/// Render a request envelope (GUI side / tests).
pub fn render_request(req: &HelperRequest) -> String {
    format!(
        "crabby-installer-helper-request schema={HELPER_SCHEMA}\n\
         typed_device={}\n\
         approved_digest={}\n\
         manifest_begin\n\
         {}\
         manifest_end\n",
        req.typed_device, req.approved_digest, req.manifest_text
    )
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict inverse of `model::json_str`: only the escapes that
/// function emits (`\"`, `\\`, `\n`, `\uXXXX` for control/
/// format chars) are accepted, and those chars never appear raw.
fn unquote_json_str(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() != 4
                        || !hex
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return None;
                    }
                    let n = u32::from_str_radix(&hex, 16).ok()?;
                    // json_str spells newline as \n and other
                    // controls as \u00xx (lowercase): accepting
                    // \u000a or \u000A too would give one value
                    // several sealed spellings/digests.
                    let ch = char::from_u32(n)?;
                    if n == 0x0a || !((n < 0x20) || n == 0x7f || is_format_char(ch)) {
                        return None;
                    }
                    out.push(ch);
                }
                _ => return None,
            },
            c if (c as u32) < 0x20 || c == '\u{7f}' || is_format_char(c) => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_uint(v: &str) -> Option<u64> {
    // Canonical decimal only: no leading zeros ("0" itself is
    // fine), so one value has exactly one sealed spelling.
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

const SCALAR_KEYS: &[&str] = &[
    "schema",
    "prototype",
    "dry_run",
    "mode",
    "disk_device",
    "disk_model",
    "disk_serial",
    "disk_size_gib",
    "disk_removable",
    "disk_is_boot_medium",
    "locale",
    "timezone",
    "keyboard",
    "username",
    "hostname",
    "admin",
    "autologin",
    "encrypt_root",
    "bootloader",
    "destructive_jobs",
];

/// Parse and structurally validate sealed manifest text.
/// Digest verification is necessary but not sufficient: every
/// field is re-established here, so a manifest with a
/// recomputed digest over hostile content still refuses.
pub fn parse_manifest(text: &str) -> Result<ParsedManifest, Vec<Refusal>> {
    let mut refusals = Vec::new();
    if text.len() > MAX_REQUEST_BYTES {
        return Err(vec![refusal(
            "manifest-oversized",
            format!("manifest exceeds {MAX_REQUEST_BYTES} bytes; refusing whole"),
        )]);
    }
    if text
        .lines()
        .filter(|l| l.starts_with("digest_sha256="))
        .count()
        != 1
    {
        return Err(vec![refusal(
            "manifest-digest-line",
            "manifest must end with exactly one digest_sha256=<64 lowercase hex> line".into(),
        )]);
    }
    if !verify_rendered(text) {
        return Err(vec![refusal(
            "manifest-digest",
            "manifest digest does not seal its body (edited, truncated or unsigned)".into(),
        )]);
    }
    let digest_hex = text
        .lines()
        .last()
        .and_then(|l| l.strip_prefix("digest_sha256="))
        .unwrap_or_default()
        .to_string();
    // Exactly one digest line, and it must be the final line:
    // a resealed manifest may not smuggle a second digest (or
    // hide content after the seal) past the parser.
    let digest_lines = text
        .lines()
        .filter(|l| l.starts_with("digest_sha256="))
        .count();
    if digest_lines != 1 || !is_hex64(&digest_hex) {
        return Err(vec![refusal(
            "manifest-digest-line",
            "manifest must end with exactly one digest_sha256=<64 lowercase hex> line".into(),
        )]);
    }

    let mut scalars: Vec<(&str, &str)> = Vec::new();
    let mut partition_lines: Vec<&str> = Vec::new();
    let mut job_lines: Vec<&str> = Vec::new();
    let mut file_lines: Vec<&str> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    // Canonical order (scalars in schema order, then
    // partitions, jobs, files, warnings, digest): a shuffled
    // resealed manifest is a second spelling of one plan
    // with a different digest, and the strict parser's whole
    // point is that the sealed form is unique.
    let mut last_rank: usize = 0;
    for line in text.lines() {
        if refusals.len() > MAX_REFUSALS {
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            refusals.push(refusal(
                "manifest-malformed-line",
                format!("manifest line without key=value: {line:?}"),
            ));
            continue;
        };
        let rank = match key {
            "partition" => 100,
            "job" => 101,
            "file" => 102,
            "warning" => 103,
            "digest_sha256" => 104,
            k => SCALAR_KEYS.iter().position(|s| *s == k).unwrap_or(105),
        };
        if rank < last_rank {
            refusals.push(refusal(
                "manifest-order",
                format!("manifest key {key:?} is out of canonical order"),
            ));
        }
        last_rank = last_rank.max(rank);
        match key {
            "digest_sha256" => {}
            "partition" if partition_lines.len() < MAX_PARTITIONS => partition_lines.push(value),
            "partition" => refusals.push(refusal(
                "manifest-too-many-partitions",
                format!("more than {MAX_PARTITIONS} partitions in the plan"),
            )),
            "job" if job_lines.len() < JOB_TABLE.len() => job_lines.push(value),
            "job" => refusals.push(refusal(
                "manifest-too-many-jobs",
                format!("more than {} jobs in the plan", JOB_TABLE.len()),
            )),
            "file" if file_lines.len() < MAX_FILES => file_lines.push(value),
            "file" => refusals.push(refusal(
                "manifest-too-many-files",
                format!("more than {MAX_FILES} generated files in the plan"),
            )),
            "warning" if warnings.len() >= MAX_WARNINGS => refusals.push(refusal(
                "manifest-too-many-warnings",
                format!("more than {MAX_WARNINGS} warnings in the plan"),
            )),
            "warning" => match unquote_json_str(value) {
                Some(w)
                    if w.chars().count() <= MAX_WARNING_CHARS
                        && !w.chars().any(|c| c.is_control()) =>
                {
                    warnings.push(w)
                }
                Some(_) => refusals.push(refusal(
                    "manifest-warning-too-long",
                    format!("warning exceeds {MAX_WARNING_CHARS} characters"),
                )),
                None => refusals.push(refusal(
                    "manifest-malformed-warning",
                    "warning value is not a strict JSON string".into(),
                )),
            },
            k if SCALAR_KEYS.contains(&k) => {
                if scalars.iter().any(|(seen, _)| *seen == k) {
                    refusals.push(refusal(
                        "manifest-duplicate-key",
                        format!("scalar key {k} appears twice"),
                    ));
                } else {
                    scalars.push((k, value));
                }
            }
            k => refusals.push(refusal(
                "manifest-unknown-key",
                format!(
                    "unknown manifest key {k:?}; the schema is the helper's whole input language"
                ),
            )),
        }
    }
    let get = |k: &str| scalars.iter().find(|(seen, _)| *seen == k).map(|(_, v)| *v);
    for k in SCALAR_KEYS {
        if get(k).is_none() {
            refusals.push(refusal(
                "manifest-missing-key",
                format!("required manifest key {k} is missing"),
            ));
        }
    }
    if !refusals.is_empty() {
        cap_refusals(&mut refusals);
        return Err(refusals);
    }
    // All scalars present exactly once from here.
    macro_rules! bad {
        ($code:expr, $msg:expr $(,)?) => {
            refusals.push(refusal($code, $msg))
        };
    }
    if get("schema").and_then(parse_uint) != Some(u64::from(MANIFEST_SCHEMA)) {
        bad!(
            "manifest-schema",
            format!("manifest schema must be {MANIFEST_SCHEMA}"),
        );
    }
    if get("prototype") != Some("true") || get("dry_run") != Some("true") {
        bad!(
            "manifest-not-prototype",
            "manifest must declare prototype=true and dry_run=true in this build".into(),
        );
    }
    let mode = get("mode").unwrap_or_default().to_string();
    if !["erase-disk", "alongside", "manual"].contains(&mode.as_str()) {
        bad!("manifest-mode", format!("unknown partition mode {mode:?}"));
    }
    let text_field = |k: &str, refusals: &mut Vec<Refusal>| -> String {
        match get(k).and_then(unquote_json_str) {
            Some(v) if !v.is_empty() => v,
            _ => {
                refusals.push(refusal(
                    "manifest-malformed-field",
                    format!("{k} must be a non-empty JSON string"),
                ));
                String::new()
            }
        }
    };
    let bool_field = |k: &str, refusals: &mut Vec<Refusal>| -> bool {
        match get(k).and_then(parse_bool) {
            Some(v) => v,
            None => {
                refusals.push(refusal(
                    "manifest-malformed-field",
                    format!("{k} must be true or false"),
                ));
                false
            }
        }
    };
    let disk_device = text_field("disk_device", &mut refusals);
    if !disk_device.is_empty() && !valid_disk_device(&disk_device) {
        bad!(
            "manifest-target",
            format!("disk_device {disk_device:?} is not a plain /dev node"),
        );
    }
    let disk_model = text_field("disk_model", &mut refusals);
    if !disk_model.is_empty()
        && (disk_model.chars().count() > 128 || disk_model.chars().any(|c| c.is_control()))
    {
        bad!(
            "manifest-disk-model",
            "disk_model must be at most 128 characters with no control characters".into(),
        );
    }
    // disk_serial is the one text field that may legitimately
    // be empty (probe exposed no serial/WWN); it must still be
    // present and a well-formed JSON string.
    let disk_serial = match get("disk_serial").and_then(unquote_json_str) {
        Some(v) => v,
        None => {
            refusals.push(refusal(
                "manifest-malformed-field",
                "disk_serial must be a JSON string (empty when unprobed)".into(),
            ));
            String::new()
        }
    };
    if !disk_serial.is_empty() && !valid_disk_serial(&disk_serial) {
        bad!(
            "manifest-disk-serial",
            "disk_serial must be the probe-normalised form: 1-64 printable ASCII \
             characters, no leading/trailing or repeated spaces"
                .into(),
        );
    }
    let locale = text_field("locale", &mut refusals);
    if !locale.is_empty() && !valid_locale(&locale) {
        bad!(
            "manifest-locale",
            format!("locale {locale:?} is not ll_CC.UTF-8")
        );
    }
    let timezone = text_field("timezone", &mut refusals);
    if !timezone.is_empty() && !valid_timezone(&timezone) {
        bad!(
            "manifest-timezone",
            format!("timezone {timezone:?} is not an IANA zone name"),
        );
    }
    let keyboard = text_field("keyboard", &mut refusals);
    if !keyboard.is_empty() && !valid_keyboard(&keyboard) {
        bad!(
            "manifest-keyboard",
            format!("keyboard {keyboard:?} is not an XKB layout code"),
        );
    }
    let username = text_field("username", &mut refusals);
    if !username.is_empty() && !valid_username(&username) {
        bad!(
            "manifest-username",
            format!("username {username:?} is not a valid unreserved login name"),
        );
    }
    let hostname = text_field("hostname", &mut refusals);
    if !hostname.is_empty() && !valid_hostname(&hostname) {
        bad!(
            "manifest-hostname",
            format!("hostname {hostname:?} is not a valid LDH name"),
        );
    }
    let bootloader = text_field("bootloader", &mut refusals);
    if !bootloader.is_empty() && !valid_bootloader(&bootloader) {
        bad!(
            "manifest-bootloader",
            format!("bootloader {bootloader:?} is not a known bootloader label"),
        );
    }
    let disk_size_gib = match get("disk_size_gib").and_then(parse_uint) {
        Some(n) if n > 0 && n <= u64::from(u32::MAX) => n as u32,
        _ => {
            bad!(
                "manifest-malformed-field",
                "disk_size_gib must be a positive integer".into(),
            );
            0
        }
    };
    let manifest = ParsedManifest {
        mode,
        disk_device,
        disk_model,
        disk_serial,
        disk_size_gib,
        disk_removable: bool_field("disk_removable", &mut refusals),
        disk_is_boot_medium: bool_field("disk_is_boot_medium", &mut refusals),
        locale,
        timezone,
        keyboard,
        username,
        hostname,
        admin: bool_field("admin", &mut refusals),
        autologin: bool_field("autologin", &mut refusals),
        encrypt_root: bool_field("encrypt_root", &mut refusals),
        bootloader,
        destructive_jobs: match get("destructive_jobs")
            .and_then(parse_uint)
            .and_then(|n| usize::try_from(n).ok())
        {
            Some(n) => n,
            None => {
                bad!(
                    "manifest-malformed-field",
                    "destructive_jobs must be a non-negative integer".into(),
                );
                0
            }
        },
        partitions: parse_partitions(&partition_lines, &mut refusals),
        jobs: parse_jobs(&job_lines, &mut refusals),
        files: parse_files(&file_lines, &mut refusals),
        warnings,
        digest_hex,
    };
    validate_structure(&manifest, &mut refusals);
    if refusals.is_empty() {
        Ok(manifest)
    } else {
        cap_refusals(&mut refusals);
        Err(refusals)
    }
}

fn parse_partitions(lines: &[&str], refusals: &mut Vec<Refusal>) -> Vec<ParsedPartition> {
    let mut out = Vec::new();
    let mut seen_uuids: Vec<String> = Vec::new();
    for line in lines {
        // <device> mount=<m> start_mib=<n|existing> size_mib=<n>
        // fs=<fs> role=<r> format=<bool> uuid=placeholder:<id>
        // Exact token order: a find-first field search would
        // accept duplicate/conflicting fields (two mount=
        // tokens, the second hiding a missing field's slot)
        // and shuffled spellings of one plan.
        let tokens: Vec<&str> = line.split(' ').collect();
        let field = |index: usize, name: &str| {
            tokens
                .get(index)
                .and_then(|t| t.strip_prefix(name))
                .and_then(|r| r.strip_prefix('='))
        };
        let parsed = (|| {
            if tokens.len() != 8 {
                return None;
            }
            let start_mib = match field(2, "start_mib")? {
                "existing" => None,
                v => Some(parse_uint(v)?),
            };
            // Placeholder UUIDs must stay labelled placeholders
            // in the generator's exact form
            // (placeholder:00000000-0000-4000-8000-<number>):
            // real UUIDs are read back after formatting, never
            // trusted from the manifest, and a placeholder
            // naming a different partition number than the
            // device node is a conflicting plan, not a variant.
            let uuid = field(7, "uuid")?.strip_prefix("placeholder:")?;
            let device_number: u64 = tokens[0]
                .bytes()
                .rev()
                .take_while(|b| b.is_ascii_digit())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|b| b as char)
                .collect::<String>()
                .parse()
                .ok()?;
            if uuid != format!("00000000-0000-4000-8000-{device_number:012}")
                || seen_uuids.iter().any(|seen| seen == uuid)
            {
                return None;
            }
            seen_uuids.push(uuid.to_string());
            Some(ParsedPartition {
                device: tokens[0].to_string(),
                mount: field(1, "mount")?.to_string(),
                start_mib,
                size_mib: parse_uint(field(3, "size_mib")?)?,
                fs: field(4, "fs")?.to_string(),
                role: field(5, "role")?.to_string(),
                format: parse_bool(field(6, "format")?)?,
            })
        })();
        match parsed {
            Some(p) if p.size_mib > 0 && !p.device.is_empty() && !p.mount.is_empty() => out.push(p),
            _ => refusals.push(refusal(
                "manifest-malformed-partition",
                format!("partition line does not match the sealed grammar: {line:?}"),
            )),
        }
    }
    out
}

fn parse_jobs(lines: &[&str], refusals: &mut Vec<Refusal>) -> Vec<ParsedJob> {
    let mut out = Vec::new();
    for line in lines {
        // <module> destructive=<bool> weight=<n> title=<json>
        let parsed = (|| {
            let (module, rest) = line.split_once(' ')?;
            let rest = rest.strip_prefix("destructive=")?;
            let (destructive, rest) = rest.split_once(' ')?;
            let rest = rest.strip_prefix("weight=")?;
            let (weight, title) = rest.split_once(' ')?;
            let title = title.strip_prefix("title=")?;
            let title = unquote_json_str(title)?;
            if title.chars().count() > 128 || title.chars().any(|c| c.is_control()) {
                return None;
            }
            Some(ParsedJob {
                module: module.to_string(),
                destructive: parse_bool(destructive)?,
                weight: u32::try_from(parse_uint(weight)?).ok()?,
                title,
            })
        })();
        match parsed {
            Some(j) => out.push(j),
            None => refusals.push(refusal(
                "manifest-malformed-job",
                format!("job line does not match the sealed grammar: {line:?}"),
            )),
        }
    }
    out
}

fn parse_files(lines: &[&str], refusals: &mut Vec<Refusal>) -> Vec<ParsedFile> {
    let mut out = Vec::new();
    for line in lines {
        // <json path> mode=<octal> bytes=<n> sha256=<hex>
        let parsed = (|| {
            let (path_json, rest) = line.rsplit_once(" mode=")?;
            let (mode, rest) = rest.split_once(" bytes=")?;
            let (bytes, sha) = rest.split_once(" sha256=")?;
            let path = unquote_json_str(path_json)?;
            if path.chars().count() > 256 {
                return None;
            }
            Some(ParsedFile {
                path,
                mode: mode.to_string(),
                bytes: parse_uint(bytes)?,
                sha256_hex: sha.to_string(),
            })
        })();
        match parsed {
            Some(f) => out.push(f),
            None => refusals.push(refusal(
                "manifest-malformed-file",
                format!("file line does not match the sealed grammar: {line:?}"),
            )),
        }
    }
    out
}

/// Structural rules re-run helper-side: job allowlist/order/
/// flags, partition geometry, generated-file containment.
fn validate_structure(m: &ParsedManifest, refusals: &mut Vec<Refusal>) {
    // Defence in depth: parse already caps these counts, but
    // the structure check must not trust that.
    if m.partitions.len() > MAX_PARTITIONS
        || m.files.len() > MAX_FILES
        || m.warnings.len() > MAX_WARNINGS
        || m.jobs.len() > JOB_TABLE.len()
    {
        refusals.push(refusal(
            "manifest-oversized-plan",
            "plan exceeds the helper's partition/file/warning/job caps".into(),
        ));
    }

    // Jobs: known modules, helper's destructive flags, table
    // order, required core, sealed destructive count.
    let mut last_rank: Option<usize> = None;
    for job in &m.jobs {
        // Generator weights are 1..=45; zero/huge weights are
        // a progress-denominator lie, not a plan variant.
        if !(1..=100).contains(&job.weight) {
            refusals.push(refusal(
                "job-weight",
                format!(
                    "job {:?} weight {} is outside 1..=100",
                    job.module, job.weight
                ),
            ));
        }
        match JOB_TABLE.iter().position(|(name, _)| *name == job.module) {
            None => refusals.push(refusal(
                "job-not-allowlisted",
                format!("job module {:?} is not in the helper allowlist", job.module),
            )),
            Some(rank) => {
                if JOB_TABLE[rank].1 != job.destructive {
                    refusals.push(refusal(
                        "job-destructive-flag",
                        format!(
                            "job {:?} declares destructive={} but the helper table says {}",
                            job.module, job.destructive, JOB_TABLE[rank].1
                        ),
                    ));
                }
                if last_rank.is_some_and(|last| rank <= last) {
                    refusals.push(refusal(
                        "job-order",
                        format!(
                            "job {:?} is out of allowlist order or duplicated",
                            job.module
                        ),
                    ));
                }
                last_rank = Some(rank);
            }
        }
    }
    for required in REQUIRED_JOBS {
        if !m.jobs.iter().any(|j| j.module == *required) {
            refusals.push(refusal(
                "job-missing",
                format!("required job {required} is absent from the plan"),
            ));
        }
    }
    let destructive = m.jobs.iter().filter(|j| j.destructive).count();
    if destructive != m.destructive_jobs {
        refusals.push(refusal(
            "destructive-count",
            format!(
                "manifest seals destructive_jobs={} but lists {destructive} destructive jobs",
                m.destructive_jobs
            ),
        ));
    }
    // LUKS job present iff the plan encrypts the root: both
    // directions refuse, so a secret is never collected for a
    // plain install nor skipped for an encrypted one.
    let has_luks = m.jobs.iter().any(|j| j.module == "luks");
    if m.encrypt_root && !has_luks {
        refusals.push(refusal(
            "plan-inconsistent",
            "encrypt_root is set but no luks job is planned".into(),
        ));
    }
    if !m.encrypt_root && has_luks {
        refusals.push(refusal(
            "plan-inconsistent",
            "a luks job is planned but encrypt_root is not set".into(),
        ));
    }

    // Partitions: device bound to the sealed disk, mount/fs/
    // role allowlists, geometry inside the sealed disk size,
    // no overlaps, no duplicate mounts/devices, root present.
    let disk_mib = u64::from(m.disk_size_gib) * 1024;
    let mut mounts: Vec<&str> = Vec::new();
    let mut devices: Vec<&str> = Vec::new();
    let mut spans: Vec<(u64, u64, &str)> = Vec::new();
    let mut total_mib: u64 = 0;
    for p in &m.partitions {
        if mounts.contains(&p.mount.as_str()) {
            refusals.push(refusal(
                "partition-duplicate-mount",
                format!("mount {:?} appears twice in the layout", p.mount),
            ));
        }
        mounts.push(&p.mount);
        if devices.contains(&p.device.as_str()) {
            refusals.push(refusal(
                "partition-duplicate-device",
                format!("device {:?} appears twice in the layout", p.device),
            ));
        }
        devices.push(&p.device);
        if partition_number(&m.disk_device, &p.device).is_none() {
            refusals.push(refusal(
                "partition-device-unbound",
                format!(
                    "partition device {:?} is not a partition node of target {:?}",
                    p.device, m.disk_device
                ),
            ));
        }
        if !valid_mount(&p.mount) {
            refusals.push(refusal(
                "partition-mount",
                format!("mount {:?} is not in the helper allowlist", p.mount),
            ));
        }
        if !valid_fs(&p.fs) {
            refusals.push(refusal(
                "partition-fs",
                format!("filesystem {:?} is not in the helper allowlist", p.fs),
            ));
        }
        if !valid_role(&p.role) {
            refusals.push(refusal(
                "partition-role",
                format!("role {:?} is not in the helper allowlist", p.role),
            ));
        }
        // Role/mount/fs consistency, as the generator emits it:
        // an ESP is fat at /boot/efi, swap is swap, the root is
        // ext4/btrfs, and a luks role only on an encrypted root.
        let inconsistent = (p.role == "esp") != (p.mount == "/boot/efi")
            || (p.role == "swap") != (p.mount == "swap")
            || (p.role == "bios_grub") != (p.mount == "bios_grub")
            || (p.role == "home") != (p.mount == "/home")
            || (p.role == "luks" && (p.mount != "/" || !m.encrypt_root))
            || (p.mount == "/" && p.role != if m.encrypt_root { "luks" } else { "root" })
            || (!matches!(
                p.mount.as_str(),
                "/" | "/boot/efi" | "/home" | "swap" | "bios_grub"
            ) && p.role != "root")
            || (p.mount == "/boot/efi" && !matches!(p.fs.as_str(), "fat32" | "vfat"))
            || (p.mount == "swap" && p.fs != "swap")
            || (p.mount == "bios_grub" && (p.fs != "none" || p.format))
            || (p.mount == "/home" && !matches!(p.fs.as_str(), "ext4" | "btrfs" | "xfs"))
            || (p.mount == "/" && !matches!(p.fs.as_str(), "ext4" | "btrfs"))
            || (matches!(
                p.mount.as_str(),
                "/boot" | "/var" | "/var/log" | "/tmp" | "/opt" | "/srv" | "/usr" | "/usr/local"
            ) && !matches!(p.fs.as_str(), "ext4" | "ext3" | "ext2" | "btrfs" | "xfs"));
        if inconsistent {
            refusals.push(refusal(
                "partition-inconsistent",
                format!(
                    "partition {:?} mount {:?} fs {:?} role {:?} do not agree",
                    p.device, p.mount, p.fs, p.role
                ),
            ));
        }
        if p.size_mib == 0 || p.size_mib > disk_mib {
            refusals.push(refusal(
                "partition-geometry",
                format!(
                    "partition {:?} size {} MiB does not fit the {} GiB disk",
                    p.device, p.size_mib, m.disk_size_gib
                ),
            ));
        }
        // Minimum sizes and format discipline, mirroring
        // configgen: the helper must not call a 1 MiB root,
        // a reformatted shared ESP (however its offset is
        // spelled), or an unformatted root "validated".
        let min_mib: u64 = match p.mount.as_str() {
            "/" => 16 * 1024,
            "/boot/efi" => 256,
            "/home" => 1024,
            "swap" => 256,
            _ => 1,
        };
        if p.size_mib < min_mib {
            refusals.push(refusal(
                "partition-too-small",
                format!(
                    "partition {:?} ({}) is {} MiB; minimum is {min_mib} MiB",
                    p.device, p.mount, p.size_mib
                ),
            ));
        }
        let required_format: Option<bool> = match p.mount.as_str() {
            "/" | "swap" => Some(true),
            "bios_grub" => Some(false),
            "/boot/efi" => Some(m.mode == "erase-disk"),
            "/home" if m.mode != "manual" => Some(true),
            _ => None,
        };
        if let Some(required) = required_format {
            if p.format != required {
                refusals.push(refusal(
                    "partition-format",
                    format!(
                        "partition {:?} ({}) format={} but the plan rules require format={required}",
                        p.device, p.mount, p.format
                    ),
                ));
            }
        }
        total_mib = total_mib.saturating_add(p.size_mib);
        match p.start_mib {
            Some(start) => {
                // New partitions: clear of the GPT head reserve
                // and of the backup GPT in the final MiB.
                let end = start.saturating_add(p.size_mib);
                if start < 1 || end > disk_mib.saturating_sub(1) {
                    refusals.push(refusal(
                        "partition-geometry",
                        format!(
                            "partition {:?} spans {start}..{end} MiB, outside the usable \
                             range of the {} GiB disk (GPT head/tail reserves)",
                            p.device, m.disk_size_gib
                        ),
                    ));
                }
                for (s, e, other) in &spans {
                    if start < *e && *s < end {
                        refusals.push(refusal(
                            "partition-overlap",
                            format!("partitions {:?} and {other:?} overlap", p.device),
                        ));
                    }
                }
                spans.push((start, end, &p.device));
            }
            None => {
                // Existing partition, offset unprobed. Erase
                // mode creates every partition, so it never
                // names an existing one. Formatting an existing
                // partition is only what the generator emits:
                // the chosen root in manual mode, and the new
                // swap in alongside mode (whose offset is not
                // known until the shrink). In particular the
                // shared alongside/manual ESP is never
                // reformatted.
                if m.mode == "erase-disk" {
                    refusals.push(refusal(
                        "partition-geometry",
                        format!(
                            "erase-disk partition {:?} claims to be existing; \
                             erase mode creates every partition",
                            p.device
                        ),
                    ));
                }
                // Manual: root always formatted, home only
                // when the user chose format, swap mkswap;
                // ESP/bios_grub never. Alongside: new swap.
                let format_allowed = (m.mode == "manual"
                    && matches!(p.mount.as_str(), "/" | "/home" | "swap"))
                    || (m.mode == "alongside" && p.mount == "swap");
                if p.format && !format_allowed {
                    refusals.push(refusal(
                        "partition-existing-format",
                        format!(
                            "existing partition {:?} (mount {:?}) may not be formatted \
                             in {:?} mode",
                            p.device, p.mount, m.mode
                        ),
                    ));
                }
            }
        }
    }
    if total_mib > disk_mib {
        refusals.push(refusal(
            "partition-geometry",
            format!(
                "partitions total {total_mib} MiB, beyond the {} GiB disk",
                m.disk_size_gib
            ),
        ));
    }
    if !mounts.contains(&"/") {
        refusals.push(refusal(
            "partition-no-root",
            "layout has no root (/) partition".into(),
        ));
    }
    if m.encrypt_root
        && !m
            .partitions
            .iter()
            .any(|p| p.mount == "/" && p.role == "luks")
    {
        refusals.push(refusal(
            "plan-inconsistent",
            "encrypt_root is set but the root partition has no luks role".into(),
        ));
    }

    // Firmware/bootloader agreement: UEFI needs an ESP and
    // no bios_grub; BIOS+GPT needs bios_grub and no ESP. A
    // mismatch is an unbootable plan, refused helper-side.
    let uefi_bootloader = m.bootloader.contains("UEFI");
    let bios_bootloader = m.bootloader.contains("BIOS");
    if uefi_bootloader && !mounts.contains(&"/boot/efi") {
        refusals.push(refusal(
            "plan-inconsistent",
            "UEFI bootloader but the layout has no EFI system partition".into(),
        ));
    }
    if uefi_bootloader && mounts.contains(&"bios_grub") {
        refusals.push(refusal(
            "plan-inconsistent",
            "UEFI bootloader but the layout contains a bios_grub partition".into(),
        ));
    }
    if bios_bootloader && !mounts.contains(&"bios_grub") {
        refusals.push(refusal(
            "plan-inconsistent",
            "BIOS bootloader but the layout has no bios_grub (EF02) partition".into(),
        ));
    }
    if bios_bootloader && mounts.contains(&"/boot/efi") {
        refusals.push(refusal(
            "plan-inconsistent",
            "BIOS bootloader but the layout contains an EFI system partition".into(),
        ));
    }
    // The generated bundle is part of the sealed plan:
    // every core config file present (exact spelling,
    // append/symlink annotations included), conditional
    // files present iff they apply. A resealed manifest
    // missing etc/fstab or the account files, carrying an
    // autologin drop-in for a non-autologin plan, or naming
    // an admin user with no sudoers drop-in is not the plan
    // the Summary step approved.
    let has_file = |path: &str| m.files.iter().any(|f| f.path == path);
    let grub_bootloader = m.bootloader.starts_with("GRUB");
    let sudoers_dropin = format!("etc/sudoers.d/{}", m.username);
    let mut file_rules: Vec<(&str, bool, &str)> = vec![
        ("etc/locale.conf", true, "locale config"),
        ("etc/vconsole.conf", true, "console keymap"),
        ("etc/default/keyboard", true, "keyboard config"),
        ("etc/timezone", true, "timezone file"),
        ("etc/localtime (symlink)", true, "localtime symlink"),
        ("etc/fstab", true, "fstab"),
        ("etc/passwd (append)", true, "passwd entry"),
        ("etc/group (append)", true, "group entry"),
        ("etc/shadow (append)", true, "shadow entry"),
        ("etc/hostname", true, "hostname file"),
        ("etc/hosts", true, "hosts file"),
        (
            "etc/crabby/install-secrets.conf",
            true,
            "two-secret protocol file",
        ),
        ("etc/default/grub", grub_bootloader, "GRUB defaults"),
        ("boot/grub/grub.cfg", grub_bootloader, "GRUB config"),
        ("etc/crypttab", m.encrypt_root, "LUKS crypttab"),
        (
            "etc/cryptsetup-initramfs/conf-hook",
            m.encrypt_root,
            "cryptsetup-initramfs conf-hook",
        ),
        (
            "etc/lightdm/lightdm.conf.d/50-crabby-autologin.conf",
            m.autologin,
            "autologin drop-in",
        ),
        // The generator seals the systemd-boot alternative
        // entry set on every UEFI plan, GRUB included.
        (
            "EFI/loader/loader.conf",
            uefi_bootloader,
            "systemd-boot loader config",
        ),
        (
            "EFI/loader/entries/crabby.conf",
            uefi_bootloader,
            "systemd-boot entry",
        ),
    ];
    file_rules.push((sudoers_dropin.as_str(), m.admin, "sudoers drop-in"));
    for (path, needed, what) in file_rules {
        if needed && !has_file(path) {
            refusals.push(refusal(
                "plan-inconsistent",
                format!("plan is missing {path} ({what})"),
            ));
        }
        if !needed && has_file(path) {
            refusals.push(refusal(
                "plan-inconsistent",
                format!("plan carries {path} ({what}) but it does not apply"),
            ));
        }
    }

    // Files: contained relative paths under the target root,
    // sane modes, sealed hashes, bounded sizes, no duplicates
    // on the bare path (append/symlink suffix stripped), in
    // the canonical sorted order build_manifest seals.
    if m.files.windows(2).any(|w| w[0].path >= w[1].path) {
        refusals.push(refusal(
            "file-order",
            "generated files are not in canonical sorted order".into(),
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for f in &m.files {
        let (bare, suffix) = if let Some(b) = f.path.strip_suffix(" (append)") {
            (b, "append")
        } else if let Some(b) = f.path.strip_suffix(" (symlink)") {
            (b, "symlink")
        } else {
            (f.path.as_str(), "")
        };
        if seen.contains(&bare) {
            refusals.push(refusal(
                "file-duplicate",
                format!("generated file {bare:?} appears twice"),
            ));
        }
        seen.push(bare);
        let contained = !bare.is_empty()
            && !bare.starts_with('/')
            && bare.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && c.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
                    })
            });
        if !contained {
            refusals.push(refusal(
                "file-path-escape",
                format!(
                    "generated file path {:?} escapes the target mount root",
                    f.path
                ),
            ));
        }
        // Suffix discipline: appends only to the account files
        // the generator appends to; the only symlink is
        // etc/localtime.
        if suffix == "append" && !matches!(bare, "etc/passwd" | "etc/group" | "etc/shadow") {
            refusals.push(refusal(
                "file-append-target",
                format!("generated file {:?} may not be an append entry", f.path),
            ));
        }
        if suffix == "symlink" && bare != "etc/localtime" {
            refusals.push(refusal(
                "file-symlink-target",
                format!(
                    "generated file {:?} may not be a symlink; only etc/localtime may",
                    f.path
                ),
            ));
        }
        // Sensitive paths: no ssh keys, no sudoers. The one
        // exception is the exact drop-in the generator emits
        // for an admin user, etc/sudoers.d/<username> at 0440;
        // every other sudoers path refuses.
        let sudoers_dropin = m.admin
            && bare
                .strip_prefix("etc/sudoers.d/")
                .is_some_and(|name| name == m.username)
            && f.mode == "0440";
        let sensitive = bare == "etc/sudoers"
            || bare.starts_with("etc/sudoers/")
            || (bare == "etc/sudoers.d" || bare.starts_with("etc/sudoers.d/")) && !sudoers_dropin
            || bare.split('/').any(|c| c == ".ssh");
        if sensitive {
            refusals.push(refusal(
                "file-sensitive-path",
                format!("generated file {:?} names a sensitive path", f.path),
            ));
        }
        let mode_value = if f.mode.len() == 4 && f.mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u32::from_str_radix(&f.mode, 8).ok()
        } else {
            None
        };
        match mode_value {
            None => refusals.push(refusal(
                "file-mode",
                format!(
                    "generated file {:?} has non-octal mode {:?}",
                    f.path, f.mode
                ),
            )),
            Some(mode) => {
                if suffix == "symlink" {
                    // Symlink permission bits are meaningless;
                    // the generator seals 0777, and only that
                    // exact spelling passes.
                    if mode != 0o777 {
                        refusals.push(refusal(
                            "file-mode",
                            format!("symlink {:?} must seal mode 0777, not {:?}", f.path, f.mode),
                        ));
                    }
                } else if mode & 0o7000 != 0
                    || mode & 0o022 != 0
                    || mode & 0o111 != 0
                    || mode & 0o400 == 0
                {
                    // Generated config: no setuid/setgid/
                    // sticky, never group/world-writable, never
                    // executable, and owner-readable (a 0000
                    // fstab is a broken install, not a variant).
                    refusals.push(refusal(
                        "file-mode",
                        format!(
                            "generated file {:?} mode {:?} carries special bits or is \
                             world-writable",
                            f.path, f.mode
                        ),
                    ));
                }
                if bare == "etc/shadow" && mode & !0o640 != 0 {
                    refusals.push(refusal(
                        "file-mode",
                        format!("etc/shadow mode {:?} is more permissive than 0640", f.mode),
                    ));
                }
            }
        }
        if !is_hex64(&f.sha256_hex) {
            refusals.push(refusal(
                "file-hash",
                format!("generated file {:?} has a malformed sha256", f.path),
            ));
        }
        if f.bytes == 0 || f.bytes > MAX_FILE_BYTES {
            refusals.push(refusal(
                "file-oversized",
                format!(
                    "generated file {:?} seals {} bytes; generated config is non-empty and capped at {MAX_FILE_BYTES}",
                    f.path, f.bytes
                ),
            ));
        }
    }
    cap_refusals(refusals);
}

/// Envelope binding only: typed confirmation, approved
/// digest, boot-medium and size-floor manifest facts. The
/// sandbox executor uses this (its image is not the probed
/// disk); real execution additionally requires the probe
/// identity check in `validate_request`.
pub fn validate_binding(req: &HelperRequest, manifest: &ParsedManifest) -> Vec<Refusal> {
    let mut refusals = Vec::new();
    // ParsedManifest fields are pub: a hand-built/mutated one
    // must not bind by matching its own forged digest/device
    // strings. Shape-check both sides of the binding.
    if !is_hex64(&manifest.digest_hex) || !is_hex64(&req.approved_digest) {
        refusals.push(refusal(
            "digest-malformed",
            "approved/sealed digest must be 64 lowercase hex characters".into(),
        ));
    }
    if !valid_disk_device(&manifest.disk_device) || !valid_disk_device(&req.typed_device) {
        refusals.push(refusal(
            "typed-confirmation-malformed",
            "typed/sealed device must be a plain /dev node".into(),
        ));
    }
    if req.typed_device != manifest.disk_device {
        refusals.push(refusal(
            "typed-confirmation-mismatch",
            format!(
                "typed confirmation {:?} does not match target {:?} exactly",
                req.typed_device, manifest.disk_device
            ),
        ));
    }
    if req.approved_digest != manifest.digest_hex {
        refusals.push(refusal(
            "digest-mismatch",
            "approved digest does not match the sealed manifest; review the plan again".into(),
        ));
    }
    if manifest.disk_is_boot_medium {
        refusals.push(refusal(
            "boot-medium",
            format!(
                "{:?} is marked as the live boot medium",
                manifest.disk_device
            ),
        ));
    }
    if manifest.disk_size_gib < MIN_DISK_GIB {
        refusals.push(refusal(
            "disk-too-small",
            format!(
                "target is {} GiB, below the {MIN_DISK_GIB} GiB floor",
                manifest.disk_size_gib
            ),
        ));
    }
    refusals
}

/// Full helper validation: envelope binding (typed device +
/// approved digest) and target re-probe identity/refusals.
/// `probed` is the helper's own probe result, never GUI data.
pub fn validate_request(
    req: &HelperRequest,
    manifest: &ParsedManifest,
    probed: &[ProbedDisk],
) -> Vec<Refusal> {
    let mut refusals = validate_binding(req, manifest);
    // Bounded scan, no collection: a hostile/buggy probe
    // list must not make validation allocate per entry.
    let mut matches: Vec<&ProbedDisk> = Vec::new();
    for d in probed.iter().take(4096) {
        if d.disk.device == manifest.disk_device {
            matches.push(d);
            if matches.len() > 1 {
                break;
            }
        }
    }
    if probed.len() > 4096 {
        refusals.push(refusal(
            "target-probe-oversized",
            format!(
                "probe returned {} disks; refusing an unbounded identity scan",
                probed.len()
            ),
        ));
    }
    if matches.len() > 1 {
        // Ambiguous identity: two probed entries claim the
        // target device, so neither can be trusted as it.
        refusals.push(refusal(
            "target-probe-duplicate",
            format!(
                "the helper's probe returned at least {} entries for {:?}; identity is ambiguous",
                matches.len(),
                manifest.disk_device
            ),
        ));
    }
    match matches.first() {
        None => refusals.push(refusal(
            "target-unprobed",
            format!(
                "{:?} was not found by the helper's own probe; identity cannot be established",
                manifest.disk_device
            ),
        )),
        Some(found) => {
            // Check the probed fact directly, not only the
            // probe's refusal list: a probe that reports the
            // boot medium but forgets the refusal must not
            // fail open.
            if found.disk.is_boot_medium
                && !found
                    .refusals
                    .iter()
                    .any(|r| matches!(r, TargetRefusal::BootMedium))
            {
                refusals.push(refusal(
                    "boot-medium",
                    format!(
                        "{:?} is the live boot medium by the helper's own probe",
                        manifest.disk_device
                    ),
                ));
            }
            let d = &found.disk;
            if d.model != manifest.disk_model
                || d.size_gib != manifest.disk_size_gib
                || d.removable != manifest.disk_removable
            {
                refusals.push(refusal(
                    "target-identity-mismatch",
                    format!(
                        "probed target (model {:?}, {} GiB, removable {}) does not match the \
                         sealed plan (model {:?}, {} GiB, removable {}); the disk may have \
                         been swapped since approval",
                        d.model,
                        d.size_gib,
                        d.removable,
                        manifest.disk_model,
                        manifest.disk_size_gib,
                        manifest.disk_removable
                    ),
                ));
            }
            // Serial/WWN binding, on top of path+model+size+
            // removable: a same-model disk swapped onto the
            // same device node must not inherit the approval.
            // Both directions fail closed. A sealed serial the
            // re-probe cannot confirm (different value, or the
            // device now exposes none) refuses; so does a plan
            // sealed with no serial when the helper's probe can
            // see one, so a GUI/probe downgrade cannot silently
            // drop the binding. Only when neither side has a
            // serial (demo/file-backed/virtual disks) does
            // identity rest on the checks above. Serials appear
            // in these local refusal messages deliberately, as
            // model/device already do; the audit log carries
            // only sanitised refusal codes, never messages.
            if !manifest.disk_serial.is_empty() {
                if d.serial.as_deref() != Some(manifest.disk_serial.as_str()) {
                    let probed = match &d.serial {
                        Some(serial) => format!("serial {serial:?}"),
                        None => "no serial exposed".to_string(),
                    };
                    refusals.push(refusal(
                        "target-serial-mismatch",
                        format!(
                            "probed target ({probed}) does not match the sealed plan \
                             (serial {:?}); the disk may have been swapped since approval",
                            manifest.disk_serial
                        ),
                    ));
                }
            } else if let Some(serial) = &d.serial {
                refusals.push(refusal(
                    "target-serial-unbound",
                    format!(
                        "the sealed plan carries no disk serial, but the helper's probe \
                         sees serial {serial:?} on {:?}; the plan was sealed without an \
                         identity the helper can see, so re-approve the plan with the \
                         current probe before installing",
                        manifest.disk_device
                    ),
                ));
            }
            for r in found.refusals.iter().take(MAX_REFUSALS) {
                let code = match r {
                    TargetRefusal::BootMedium => "boot-medium",
                    TargetRefusal::HostsRunningRoot => "hosts-running-root",
                    TargetRefusal::HasMountedPartitions(_) => "target-mounted",
                    TargetRefusal::VirtualDevice => "virtual-device",
                    TargetRefusal::UnknownSize => "unknown-size",
                };
                refusals.push(refusal(code, r.describe()));
            }
        }
    }
    cap_refusals(&mut refusals);
    refusals
}

/// Gates that still refuse destructive execution after a plan
/// validates. Enumerated, never silent.
pub fn execution_gate_refusals() -> Vec<Refusal> {
    vec![
        refusal(
            "qemu-gate",
            "QEMU install-to-virtual-disk test has not passed (gate 3)".into(),
        ),
        refusal(
            "hardware-gate",
            "real-hardware install test has not passed (gate 5)".into(),
        ),
        refusal(
            "prototype-build",
            "this is a prototype build: destructive execution is refused in code".into(),
        ),
    ]
}

/// One structured progress event line. The GUI renders; it
/// cannot steer. Codes are stable and machine-readable.
/// One log/event field value, sanitised so nothing in it can
/// forge a field or a new line: anything outside a small
/// alphabet becomes `_`.
fn sanitize_field(v: &str) -> String {
    v.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "/._:-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn event_line(kind: &str, fields: &[(&str, &str)]) -> String {
    // Bounded: kind/keys/values are short codes, digests and
    // device nodes; truncating a hostile oversized field
    // fails any downstream binding closed instead of
    // allocating an unbounded event line.
    let truncate = |s: &str| -> String { sanitize_field(s).chars().take(256).collect() };
    let mut out = format!("event={}", truncate(kind));
    for (k, v) in fields.iter().take(32) {
        let (k, v) = (truncate(k), truncate(v));
        let (k, v) = (k.as_str(), v.as_str());
        // Values are helper-generated (codes, digests, device
        // nodes); refuse anything that could forge a field.
        out.push_str(&format!(" {}={}", sanitize_field(k), sanitize_field(v)));
    }
    out.push('\n');
    out
}

/// Audit record for one helper invocation. Secrets are never
/// part of a request, so never part of the log.
pub fn audit_line(
    timestamp: &str,
    helper_uid: Option<u32>,
    peer: Option<&PeerCred>,
    manifest: Option<&ParsedManifest>,
    verdict: &str,
    refusals: &[Refusal],
) -> String {
    let digest = manifest.map(|m| m.digest_hex.as_str()).unwrap_or("-");
    let device = manifest.map(|m| m.disk_device.as_str()).unwrap_or("-");
    let codes: Vec<String> = refusals
        .iter()
        .take(MAX_REFUSALS + 1)
        .map(|r| sanitize_field(r.code).chars().take(64).collect())
        .collect();
    // Every interpolated field is sanitised exactly like an
    // event value: a hostile timestamp/device/verdict string
    // cannot forge fields or extra audit lines.
    format!(
        "ts={} helper_uid={} peer_uid={} peer_pid={} digest_sha256={} target={} verdict={} refusals={}\n",
        sanitize_field(timestamp),
        helper_uid
            .map(|u| u.to_string())
            .unwrap_or_else(|| "-".into()),
        peer.map(|p| p.uid.to_string())
            .unwrap_or_else(|| "-".into()),
        peer.and_then(|p| p.pid)
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into()),
        sanitize_field(digest),
        sanitize_field(device),
        sanitize_field(verdict),
        if codes.is_empty() {
            "-".to_string()
        } else {
            codes.join(",")
        }
    )
}

/// Effective uid via the same `/proc/self/status` pattern the
/// helper binary uses for its audit record. `None` where that
/// is unavailable (non-Linux), in which case the owner check
/// is skipped and mode/link/regular checks still apply.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Append one audit line. The log is append-only evidence:
/// the path must be absolute, symlinked parent components
/// refuse, and the file itself is opened
/// `O_NONBLOCK|O_NOFOLLOW` (a planted FIFO refuses instead of
/// hanging the helper), created 0600, then fstat-checked
/// before any write: regular file, single link, no group/
/// other permission bits (a pre-planted permissive log
/// refuses rather than being appended to), owned by the
/// helper's effective uid where that is knowable. The write
/// is synced before success is reported.
pub fn append_audit_log(path: &Path, line: &str) -> Result<(), String> {
    use std::io::Write;
    // One bounded, LF-terminated record: anything else could
    // forge extra audit lines or fill the log in one call.
    if line.len() > 4096
        || !line.ends_with('\n')
        || line[..line.len() - 1].chars().any(|c| c.is_control())
    {
        return Err("audit record is not a single bounded line; refusing".into());
    }
    if !path.is_absolute() {
        return Err(format!("audit log path {path:?} is not absolute; refusing"));
    }
    refuse_symlinked_dir_components(path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(target_os = "macos"))]
        const FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
        opts.custom_flags(FLAGS).mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("audit log {path:?}: {e}"))?;
    let md = file
        .metadata()
        .map_err(|e| format!("audit log {path:?}: {e}"))?;
    if !md.is_file() {
        return Err(format!("audit log {path:?} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.nlink() != 1 {
            return Err(format!(
                "audit log {path:?} has {} hard links; refusing",
                md.nlink()
            ));
        }
        if md.mode() & 0o077 != 0 {
            return Err(format!(
                "audit log {path:?} mode {:o} grants group/other access; refusing",
                md.mode() & 0o7777
            ));
        }
        if let Some(euid) = effective_uid() {
            if md.uid() != euid {
                return Err(format!(
                    "audit log {path:?} is owned by uid {}, not the helper's euid {euid}; refusing",
                    md.uid()
                ));
            }
        }
    }
    file.write_all(line.as_bytes())
        .map_err(|e| format!("audit log {path:?}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("audit log {path:?}: {e}"))
}

/// Every existing parent component of `path` must be a plain
/// directory, not a symlink (macOS canonical /tmp, /var, /etc
/// links exempt, as elsewhere in this crate's guards).
pub fn refuse_symlinked_dir_components(path: &Path) -> Result<(), String> {
    let mut current = std::path::PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (i, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        if i + 1 == components.len() {
            break; // the file itself is checked by the open
        }
        if let Ok(md) = std::fs::symlink_metadata(&current) {
            if md.file_type().is_symlink() {
                let canonical_macos = cfg!(target_os = "macos")
                    && matches!(current.to_str(), Some("/tmp" | "/var" | "/etc"));
                if !canonical_macos {
                    return Err(format!(
                        "refusing symlinked directory component {current:?}"
                    ));
                }
            } else if !md.is_dir() {
                return Err(format!("path component {current:?} is not a directory"));
            }
        }
    }
    Ok(())
}

/// Kernel-reported credentials of the process on the other
/// end of the helper's Unix socket (SO_PEERCRED). The kernel
/// fills these in at connect time; the peer cannot forge
/// them, unlike anything inside the request text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: Option<i32>,
    pub uid: u32,
    pub gid: u32,
}

/// Who may talk to the helper over its socket. Under polkit
/// the helper runs as root and the GUI peer is the desktop
/// user polkit authorised: that uid reaches the helper as
/// `PKEXEC_UID` in its own environment (set by pkexec, not
/// forgeable by the peer) or an explicit `--allow-uid` from
/// the launcher; when an allow-uid is known the peer must
/// match it exactly. With neither, only root or the helper's
/// own uid may connect (same-user development, tests, and a
/// root-run live-session GUI). A peer outside the policy is
/// refused before its request is read.
pub fn peer_policy_refusal(
    peer: &PeerCred,
    helper_uid: Option<u32>,
    allow_uid: Option<u32>,
) -> Option<Refusal> {
    let allowed = match allow_uid {
        Some(uid) => peer.uid == uid,
        None => peer.uid == 0 || Some(peer.uid) == helper_uid,
    };
    if allowed {
        None
    } else {
        Some(refusal(
            "peer-not-allowed",
            format!(
                "socket peer uid {} is not the authorised user; refusing before reading the request",
                peer.uid
            ),
        ))
    }
}

/// Two-secret protocol. An install needs two distinct
/// secrets, with distinct presence rules:
///
/// * **User password** — always required at execute dispatch
///   (every plan creates the user account), forbidden for
///   validation. Transported on `--user-password-fd`.
/// * **LUKS passphrase** — required at execute iff the plan
///   encrypts the root, forbidden otherwise and for
///   validation. Transported on `--luks-passphrase-fd`
///   (legacy alias `--secret-fd`).
///
/// Secrets never travel in the manifest, request envelope,
/// argv, environment, events, or the audit log. They arrive
/// on separate inherited pipe fds the GUI creates for this
/// one invocation, are held only in memory in [`Secret`],
/// and are overwritten on drop/clear. Presence/absence is
/// enforced per secret, helper-side
/// ([`secret_presence_refusals`]), fail-closed both ways:
/// the helper never accepts secret material it has no use
/// for, and never executes without material it needs.
///
/// The sandbox execution backend hashes the user password
/// (SHA-512-crypt `$6$`, `crate::shadow_crypt`) into the
/// installed shadow entry, replacing the sealed plan's
/// `configgen::PASSWORD_PENDING_MARKER` placeholder and
/// refusing if hashing fails. Real `--execute` remains
/// gate-refused, so no real disk has had a password set by
/// this code yet (docs/DISTRO_HELPER.md).
pub const MAX_SECRET_BYTES: usize = 4096;
/// Minimum characters for either secret, matching the
/// wizard's user-password / LUKS-passphrase floor. The
/// helper re-checks it; a GUI that skipped validation
/// cannot seal a weak secret past the helper.
pub const MIN_SECRET_CHARS: usize = 8;

#[derive(PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Validate raw secret bytes: non-empty, bounded, one
    /// line (a single trailing newline is stripped), no NUL.
    /// The bytes themselves are never echoed in errors.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Result<Secret, String> {
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        if bytes.is_empty() {
            // Zero the rejected copy too.
            for b in &mut bytes {
                *b = 0;
            }
            return Err("secret is empty".into());
        }
        if bytes.len() > MAX_SECRET_BYTES {
            for b in &mut bytes {
                *b = 0;
            }
            return Err(format!("secret exceeds {MAX_SECRET_BYTES} bytes"));
        }
        if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
            for b in &mut bytes {
                *b = 0;
            }
            return Err("secret must be a single line without NUL bytes".into());
        }
        // Both secrets are typed text: non-UTF-8 bytes would
        // hash/unlock to a credential the user cannot type at
        // the login/LUKS prompt, and lossy character counting
        // would misjudge the length floor.
        if std::str::from_utf8(&bytes).is_err() {
            for b in &mut bytes {
                *b = 0;
            }
            return Err("secret must be valid UTF-8 text".into());
        }
        Ok(Secret(bytes))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Character count (UTF-8 aware) for the length floor;
    /// never rendered or logged.
    pub fn char_len(&self) -> usize {
        // from_bytes guarantees UTF-8; the byte-length
        // fallback only covers a hand-constructed value and
        // never undercounts.
        std::str::from_utf8(&self.0)
            .map(|s| s.chars().count())
            .unwrap_or(self.0.len())
    }

    /// Raw bytes for the one legitimate consumer: the GUI
    /// client writing them to the helper's inherited secret
    /// pipe (or the backend hashing them). Crate-internal so
    /// no other surface can read a secret back out.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Overwrite the bytes in place (used after transport /
    /// hashing, before drop, so the live window is minimal).
    pub fn clear(&mut self) {
        for b in &mut self.0 {
            *b = 0;
        }
        std::hint::black_box(&self.0);
        self.0.clear();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No value, no exact length.
        write!(f, "Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        for b in &mut self.0 {
            *b = 0;
        }
        std::hint::black_box(&self.0);
    }
}

/// Which of the two secrets are present (supplied) or
/// required. Presence booleans are safe to render/log;
/// values and lengths never are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretPresence {
    pub user_password: bool,
    pub luks_passphrase: bool,
}

impl SecretPresence {
    pub fn none() -> Self {
        Self::default()
    }
}

/// The two secrets for one execute dispatch. Consumed by
/// the transport/backend and cleared afterwards; `Debug`
/// shows presence only.
#[derive(Default)]
pub struct InstallSecrets {
    pub user_password: Option<Secret>,
    pub luks_passphrase: Option<Secret>,
}

impl InstallSecrets {
    pub fn new(user_password: Option<Secret>, luks_passphrase: Option<Secret>) -> Self {
        Self {
            user_password,
            luks_passphrase,
        }
    }
    pub fn none() -> Self {
        Self::default()
    }
    pub fn presence(&self) -> SecretPresence {
        SecretPresence {
            user_password: self.user_password.is_some(),
            luks_passphrase: self.luks_passphrase.is_some(),
        }
    }
    /// Overwrite and drop both secrets.
    pub fn clear(&mut self) {
        if let Some(secret) = &mut self.user_password {
            secret.clear();
        }
        if let Some(secret) = &mut self.luks_passphrase {
            secret.clear();
        }
        self.user_password = None;
        self.luks_passphrase = None;
    }
}

impl std::fmt::Debug for InstallSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallSecrets")
            .field("user_password", &self.user_password.is_some())
            .field("luks_passphrase", &self.luks_passphrase.is_some())
            .finish()
    }
}

/// Secrets an execute dispatch of this plan requires: user
/// password always, LUKS passphrase iff encrypting.
pub fn secret_requirements(manifest: &ParsedManifest) -> SecretPresence {
    SecretPresence {
        user_password: true,
        luks_passphrase: manifest.encrypt_root || manifest.jobs.iter().any(|j| j.module == "luks"),
    }
}

/// Per-secret presence rules, checked once the manifest is
/// parsed, helper-side and (identically) in client
/// preflight. Validation takes no secrets at all; execution
/// takes exactly the required set. Every violation is a
/// refusal with a per-secret code; messages never carry
/// secret material.
pub fn secret_presence_refusals(
    manifest: &ParsedManifest,
    supplied: SecretPresence,
    executing: bool,
) -> Vec<Refusal> {
    let required = secret_requirements(manifest);
    let mut refusals = Vec::new();
    if executing {
        if required.user_password && !supplied.user_password {
            refusals.push(refusal(
                "user-password-missing",
                "execution requires the user password on --user-password-fd; it is never in the plan".into(),
            ));
        }
        if required.luks_passphrase && !supplied.luks_passphrase {
            refusals.push(refusal(
                "luks-passphrase-missing",
                "plan encrypts the root filesystem but no LUKS passphrase was supplied on --luks-passphrase-fd".into(),
            ));
        }
        if !required.luks_passphrase && supplied.luks_passphrase {
            refusals.push(refusal(
                "luks-passphrase-unexpected",
                "a LUKS passphrase was supplied but this plan does not encrypt the root filesystem"
                    .into(),
            ));
        }
    } else {
        if supplied.user_password {
            refusals.push(refusal(
                "user-password-unexpected",
                "a user password was supplied for validation; validation never needs secret material, send it only with execution".into(),
            ));
        }
        if supplied.luks_passphrase {
            refusals.push(refusal(
                "luks-passphrase-unexpected",
                "a LUKS passphrase was supplied for validation; validation never needs secret material, send it only with execution".into(),
            ));
        }
    }
    refusals
}

/// Presence + shape rules over the actual secrets: the
/// presence matrix plus the minimum-length floor per
/// supplied secret. This is what the helper binary runs
/// after reading the fds, before any gate opens.
pub fn install_secrets_refusals(
    manifest: &ParsedManifest,
    secrets: &InstallSecrets,
    executing: bool,
) -> Vec<Refusal> {
    let mut refusals = secret_presence_refusals(manifest, secrets.presence(), executing);
    if executing {
        if let Some(secret) = &secrets.user_password {
            if secret.char_len() < MIN_SECRET_CHARS {
                refusals.push(refusal(
                    "user-password-too-short",
                    format!("user password must be at least {MIN_SECRET_CHARS} characters"),
                ));
            }
        }
        if let Some(secret) = &secrets.luks_passphrase {
            if secret.char_len() < MIN_SECRET_CHARS {
                refusals.push(refusal(
                    "luks-passphrase-too-short",
                    format!("LUKS passphrase must be at least {MIN_SECRET_CHARS} characters"),
                ));
            }
        }
    }
    refusals
}

/// Digest of a manifest body, for callers sealing test
/// fixtures the same way `build_manifest` does.
pub fn seal_body(body: &str) -> String {
    format!("{body}digest_sha256={}\n", sha256_hex(body.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::build_manifest;
    use crate::model::{Disk, InstallerState};

    fn ready() -> InstallerState {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        s
    }

    fn sealed() -> (String, String, String) {
        let m = build_manifest(&ready()).unwrap();
        (m.render_text(), m.digest_hex.clone(), m.disk_device.clone())
    }

    fn probed_matching() -> Vec<ProbedDisk> {
        let m = build_manifest(&ready()).unwrap();
        vec![ProbedDisk {
            disk: Disk {
                device: m.disk_device.clone(),
                model: m.disk_model.clone(),
                serial: if m.disk_serial.is_empty() {
                    None
                } else {
                    Some(m.disk_serial.clone())
                },
                size_gib: m.disk_size_gib,
                removable: m.disk_removable,
                is_boot_medium: false,
                refusal: None,
                partitions: Vec::new(),
            },
            refusals: Vec::new(),
        }]
    }

    /// Seal a manifest whose state disk carries `serial`
    /// (`None` = probe exposed none, sealed empty).
    fn sealed_with_serial(serial: Option<&str>) -> (String, String, String) {
        let mut state = ready();
        let index = state.disk;
        state.disks[index].serial = serial.map(str::to_string);
        let m = build_manifest(&state).unwrap();
        (m.render_text(), m.digest_hex.clone(), m.disk_device.clone())
    }

    /// Helper re-probe of the sealed target, identical to the
    /// manifest except for the probed serial under test.
    fn probed_with_serial(manifest: &ParsedManifest, serial: Option<&str>) -> Vec<ProbedDisk> {
        vec![ProbedDisk {
            disk: Disk {
                device: manifest.disk_device.clone(),
                model: manifest.disk_model.clone(),
                serial: serial.map(str::to_string),
                size_gib: manifest.disk_size_gib,
                removable: manifest.disk_removable,
                is_boot_medium: false,
                refusal: None,
                partitions: Vec::new(),
            },
            refusals: Vec::new(),
        }]
    }

    fn request(text: &str, digest: &str, device: &str) -> HelperRequest {
        HelperRequest {
            typed_device: device.to_string(),
            approved_digest: digest.to_string(),
            manifest_text: text.to_string(),
        }
    }

    fn reseal(text: &str, from: &str, to: &str) -> String {
        let body = text.split("digest_sha256=").next().unwrap();
        seal_body(&body.replace(from, to))
    }

    #[test]
    fn sealed_manifest_parses_and_validates_against_matching_probe() {
        let (text, digest, device) = sealed();
        let parsed = parse_manifest(&text).unwrap();
        assert_eq!(parsed.digest_hex, digest);
        assert_eq!(parsed.disk_device, device);
        assert!(!parsed.jobs.is_empty() && !parsed.files.is_empty());
        let req = request(&text, &digest, &device);
        assert!(validate_request(&req, &parsed, &probed_matching()).is_empty());
        // Envelope round-trips.
        assert_eq!(parse_request(&render_request(&req)).unwrap(), req);
    }

    #[test]
    fn tampered_or_resealed_hostile_manifests_refuse() {
        let (text, _, _) = sealed();
        // Plain tamper: digest no longer seals.
        let tampered = text.replace("erase-disk", "alongside");
        assert_eq!(
            parse_manifest(&tampered).unwrap_err()[0].code,
            "manifest-digest"
        );
        // Resealed with an unknown key: parser still refuses.
        let body = text.split("digest_sha256=").next().unwrap();
        let hostile = seal_body(&format!("{body}evil=\"x\"\n"));
        assert!(parse_manifest(&hostile)
            .unwrap_err()
            .iter()
            .any(|r| r.code == "manifest-unknown-key"));
        // Resealed duplicate scalar refuses.
        let dup = seal_body(&format!("{body}mode=\"manual\"\n"));
        assert!(parse_manifest(&dup)
            .unwrap_err()
            .iter()
            .any(|r| r.code == "manifest-duplicate-key"));
        // Resealed destructive-flag flip refuses against the table.
        let flipped = reseal(
            &text,
            "partition destructive=true",
            "partition destructive=false",
        );
        assert!(parse_manifest(&flipped)
            .unwrap_err()
            .iter()
            .any(|r| r.code == "job-destructive-flag"));
        // Resealed unknown job module refuses.
        let unknown = reseal(&text, "job=mount ", "job=shell ");
        assert!(parse_manifest(&unknown)
            .unwrap_err()
            .iter()
            .any(|r| r.code == "job-not-allowlisted"));
        // Resealed file-path escape refuses.
        let escape = reseal(&text, "\"etc/fstab\"", "\"../etc/fstab\"");
        assert!(parse_manifest(&escape)
            .unwrap_err()
            .iter()
            .any(|r| r.code == "file-path-escape"));
    }

    #[test]
    fn binding_and_probe_refusals_enumerate() {
        let (text, digest, device) = sealed();
        let parsed = parse_manifest(&text).unwrap();
        // Typed mismatch + approved mismatch + unprobed.
        let req = request(&text, &"0".repeat(64), "/dev/sdz");
        let codes: Vec<&str> = validate_request(&req, &parsed, &[])
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(codes.contains(&"typed-confirmation-mismatch"), "{codes:?}");
        assert!(codes.contains(&"digest-mismatch"), "{codes:?}");
        assert!(codes.contains(&"target-unprobed"), "{codes:?}");
        // Identity mismatch: disk swapped since approval.
        let mut probed = probed_matching();
        probed[0].disk.size_gib += 1;
        let req = request(&text, &digest, &device);
        assert!(validate_request(&req, &parsed, &probed)
            .iter()
            .any(|r| r.code == "target-identity-mismatch"));
        // Probe refusals map through with stable codes.
        let mut probed = probed_matching();
        probed[0].refusals = vec![
            TargetRefusal::BootMedium,
            TargetRefusal::HasMountedPartitions(vec!["nvme0n1p2".into()]),
        ];
        let codes: Vec<&str> = validate_request(&req, &parsed, &probed)
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(codes.contains(&"boot-medium"), "{codes:?}");
        assert!(codes.contains(&"target-mounted"), "{codes:?}");
    }

    #[test]
    fn serial_binding_matrix() {
        // Sealed serial (single internal space is the
        // probe-normalised form) + matching re-probe passes.
        let (text, digest, device) = sealed_with_serial(Some("WD ABC123"));
        let parsed = parse_manifest(&text).unwrap();
        assert_eq!(parsed.disk_serial, "WD ABC123");
        let req = request(&text, &digest, &device);
        assert!(validate_request(
            &req,
            &parsed,
            &probed_with_serial(&parsed, Some("WD ABC123"))
        )
        .is_empty());
        // Sealed + different probed serial: same-model swap.
        let refusals = validate_request(
            &req,
            &parsed,
            &probed_with_serial(&parsed, Some("WD XYZ999")),
        );
        let mismatch = refusals
            .iter()
            .find(|r| r.code == "target-serial-mismatch")
            .expect("different probed serial must refuse");
        assert!(mismatch.message.contains("\"WD ABC123\""), "{mismatch:?}");
        assert!(mismatch.message.contains("\"WD XYZ999\""), "{mismatch:?}");
        assert!(mismatch.message.contains("swapped"), "{mismatch:?}");
        // The audit log carries only the sanitised code, never
        // the serial-bearing message, so no line can be forged.
        let audit = audit_line("123", Some(0), None, Some(&parsed), "refused", &refusals);
        assert_eq!(audit.matches('\n').count(), 1, "{audit:?}");
        assert!(audit.contains("target-serial-mismatch"), "{audit:?}");
        assert!(!audit.contains("WD ABC123"), "{audit:?}");
        assert_eq!(
            event_line("refused", &[("serial", "WD ABC=123\nforged=1")]),
            "event=refused serial=WD_ABC_123_forged_1\n"
        );
        // Sealed + probed exposes none: identity unconfirmable.
        let refusals = validate_request(&req, &parsed, &probed_with_serial(&parsed, None));
        let mismatch = refusals
            .iter()
            .find(|r| r.code == "target-serial-mismatch")
            .expect("probed None against a sealed serial must refuse");
        assert!(
            mismatch.message.contains("no serial exposed"),
            "{mismatch:?}"
        );
        assert!(mismatch.message.contains("\"WD ABC123\""), "{mismatch:?}");

        // Empty sealed + probed serial: the plan was sealed
        // without an identity the helper can see (downgrade).
        let (text, digest, device) = sealed_with_serial(None);
        let parsed = parse_manifest(&text).unwrap();
        assert!(parsed.disk_serial.is_empty());
        let req = request(&text, &digest, &device);
        let refusals = validate_request(
            &req,
            &parsed,
            &probed_with_serial(&parsed, Some("WD ABC123")),
        );
        let unbound = refusals
            .iter()
            .find(|r| r.code == "target-serial-unbound")
            .expect("empty sealed serial against a probed serial must refuse");
        assert!(unbound.message.contains("\"WD ABC123\""), "{unbound:?}");
        assert!(unbound.message.contains("re-approve"), "{unbound:?}");
        // Empty sealed + probed None: no new refusal (demo /
        // file-backed / virtual disks keep the other checks).
        assert!(validate_request(&req, &parsed, &probed_with_serial(&parsed, None)).is_empty());
    }

    #[test]
    fn malformed_disk_serial_forms_refuse_at_parse() {
        let (text, _, _) = sealed();
        assert!(text.contains("disk_serial=\"\""), "{text}");
        // A well-formed serial with a single internal space
        // parses, resealed digest notwithstanding.
        let good = reseal(&text, "disk_serial=\"\"", "disk_serial=\"WD ABC123\"");
        assert_eq!(parse_manifest(&good).unwrap().disk_serial, "WD ABC123");
        for bad in [
            format!("disk_serial=\"{}\"", "A".repeat(65)), // too long
            "disk_serial=\" ABC123\"".to_string(),         // leading space
            "disk_serial=\"ABC123 \"".to_string(),         // trailing space
            "disk_serial=\"ABC  123\"".to_string(),        // double space
            // Control character, JSON-escaped as json_str emits.
            "disk_serial=\"ABC\\u0001123\"".to_string(),
        ] {
            let resealed = reseal(&text, "disk_serial=\"\"", &bad);
            assert!(
                codes(&resealed).contains(&"manifest-disk-serial"),
                "{bad:?} must refuse at parse"
            );
        }
    }

    #[test]
    fn request_envelope_is_strict_and_bounded() {
        let (text, digest, device) = sealed();
        let req = request(&text, &digest, &device);
        let good = render_request(&req);
        assert!(parse_request(&good).is_ok());
        assert!(parse_request(&good.replace("schema=1", "schema=2")).is_err());
        assert!(parse_request(&format!("{good}extra=1\n")).is_err());
        assert!(parse_request(&good.replace("manifest_end\n", "")).is_err());
        let dup = good.replace(
            "approved_digest=",
            &format!("typed_device={device}\napproved_digest="),
        );
        assert!(parse_request(&dup).is_err());
        assert!(parse_request(&"x".repeat(MAX_REQUEST_BYTES + 1)).is_err());
    }

    #[test]
    fn audit_log_appends_and_refuses_symlink_redirect() {
        let dir = std::env::temp_dir().join(format!("crabby-helper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("helper.log");
        append_audit_log(&log, "one\n").unwrap();
        append_audit_log(&log, "two\n").unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "one\ntwo\n");
        #[cfg(unix)]
        {
            let victim = dir.join("victim.log");
            std::fs::write(&victim, "keep\n").unwrap();
            let link = dir.join("link.log");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(append_audit_log(&link, "evil\n").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
            let real_dir = dir.join("real");
            std::fs::create_dir_all(&real_dir).unwrap();
            let dir_link = dir.join("dirlink");
            std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
            assert!(append_audit_log(&dir_link.join("helper.log"), "evil\n").is_err());
            assert!(!real_dir.join("helper.log").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn events_and_audit_never_carry_secrets_or_forged_fields() {
        let line = event_line("refused", &[("code", "boot-medium"), ("x", "a b=c\nd")]);
        assert_eq!(line, "event=refused code=boot-medium x=a_b_c_d\n");
        let peer = PeerCred {
            pid: Some(4242),
            uid: 1000,
            gid: 1000,
        };
        let audit = audit_line(
            "123",
            Some(0),
            Some(&peer),
            None,
            "refused",
            &execution_gate_refusals(),
        );
        assert!(audit.contains("peer_uid=1000 peer_pid=4242"));
        assert!(audit.contains("verdict=refused"));
        assert!(audit.contains("qemu-gate,hardware-gate,prototype-build"));
    }

    #[test]
    fn peer_policy_matrix() {
        let peer = |uid| PeerCred {
            pid: Some(1),
            uid,
            gid: uid,
        };
        // Polkit shape: helper root, authorised desktop user.
        assert!(peer_policy_refusal(&peer(1000), Some(0), Some(1000)).is_none());
        // Explicit allow-uid is exact: even root must match it.
        assert!(peer_policy_refusal(&peer(0), Some(0), Some(1000)).is_some());
        let r = peer_policy_refusal(&peer(1001), Some(0), Some(1000)).unwrap();
        assert_eq!(r.code, "peer-not-allowed");
        // No allow-uid: root or the helper's own uid only.
        assert!(peer_policy_refusal(&peer(0), Some(0), None).is_none());
        assert!(peer_policy_refusal(&peer(1000), Some(1000), None).is_none());
        assert!(peer_policy_refusal(&peer(1000), Some(0), None).is_some());
        assert!(peer_policy_refusal(&peer(1000), None, None).is_some());
    }

    #[test]
    fn secret_shape_and_presence_rules() {
        assert_eq!(Secret::from_bytes(b"hunter2\n".to_vec()).unwrap().len(), 7);
        assert_eq!(
            Secret::from_bytes(b"hunter2\r\n".to_vec()).unwrap().len(),
            7
        );
        assert!(Secret::from_bytes(Vec::new()).is_err());
        assert!(Secret::from_bytes(b"\n".to_vec()).is_err());
        assert!(Secret::from_bytes(vec![b'x'; MAX_SECRET_BYTES + 1]).is_err());
        assert!(Secret::from_bytes(b"two\nlines".to_vec()).is_err());
        assert!(Secret::from_bytes(b"nul\0byte".to_vec()).is_err());
        let secret = Secret::from_bytes(b"hunter2".to_vec()).unwrap();
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(!dbg.contains('7'), "Debug leaks exact length: {dbg}");
    }

    fn codes(text: &str) -> Vec<&'static str> {
        parse_manifest(text)
            .unwrap_err()
            .iter()
            .map(|r| r.code)
            .collect()
    }

    #[test]
    fn two_secret_presence_matrix() {
        let (text, _, _) = sealed();
        let mut plain = parse_manifest(&text).unwrap();
        plain.encrypt_root = false;
        plain.jobs.retain(|j| j.module != "luks");
        let mut luks = plain.clone();
        luks.encrypt_root = true;
        let codes = |m: &ParsedManifest, user: bool, luks_pw: bool, executing: bool| {
            secret_presence_refusals(
                m,
                SecretPresence {
                    user_password: user,
                    luks_passphrase: luks_pw,
                },
                executing,
            )
            .iter()
            .map(|r| r.code)
            .collect::<Vec<_>>()
        };
        // Plain execute: user password always, LUKS never.
        assert_eq!(codes(&plain, true, false, true), Vec::<&str>::new());
        assert_eq!(codes(&plain, false, false, true), ["user-password-missing"]);
        assert_eq!(
            codes(&plain, true, true, true),
            ["luks-passphrase-unexpected"]
        );
        assert_eq!(
            codes(&plain, false, true, true),
            ["user-password-missing", "luks-passphrase-unexpected"]
        );
        // LUKS execute: both required.
        assert_eq!(codes(&luks, true, true, true), Vec::<&str>::new());
        assert_eq!(codes(&luks, true, false, true), ["luks-passphrase-missing"]);
        assert_eq!(codes(&luks, false, true, true), ["user-password-missing"]);
        assert_eq!(
            codes(&luks, false, false, true),
            ["user-password-missing", "luks-passphrase-missing"]
        );
        // Validation: neither, ever.
        assert_eq!(codes(&plain, false, false, false), Vec::<&str>::new());
        assert_eq!(codes(&luks, false, false, false), Vec::<&str>::new());
        assert_eq!(
            codes(&luks, true, true, false),
            ["user-password-unexpected", "luks-passphrase-unexpected"]
        );
        // Shape: short secrets refuse per-secret, values absent.
        let secrets = InstallSecrets::new(
            Some(Secret::from_bytes(b"short".to_vec()).unwrap()),
            Some(Secret::from_bytes(b"also-short-ok".to_vec()).unwrap()),
        );
        let refusals = install_secrets_refusals(&luks, &secrets, true);
        assert_eq!(refusals.len(), 1);
        assert_eq!(refusals[0].code, "user-password-too-short");
        assert!(!format!("{secrets:?}").contains("short"));
        assert!(!refusals[0].message.contains("short"));
    }

    #[test]
    fn secrets_never_in_manifest_request_events_or_audit() {
        let (text, digest, device) = sealed();
        let req = request(&text, &digest, &device);
        let manifest = parse_manifest(&text).unwrap();
        let mut secrets = InstallSecrets::new(
            Some(Secret::from_bytes(b"user-secret-value-9".to_vec()).unwrap()),
            Some(Secret::from_bytes(b"luks-secret-value-9".to_vec()).unwrap()),
        );
        let surfaces = format!(
            "{}\n{}\n{}\n{}",
            render_request(&req),
            event_line("validated", &[("digest", &digest), ("target", &device)]),
            audit_line("1", Some(0), None, Some(&manifest), "refused", &[]),
            format!("{secrets:?}")
        );
        assert!(!surfaces.contains("user-secret-value"), "{surfaces}");
        assert!(!surfaces.contains("luks-secret-value"), "{surfaces}");
        secrets.clear();
        assert_eq!(secrets.presence(), SecretPresence::none());
    }

    #[test]
    fn reserved_username_parity_with_wizard() {
        for name in ["root", "sudo", "admin", "systemd-foo", "crabby", "www-data"] {
            assert!(!valid_username(name), "{name}");
            assert_eq!(valid_username(name), crate::model::valid_username(name));
        }
        assert!(valid_username("roshan"));
    }

    #[test]
    fn luks_and_bios_structure_require_boot_files_and_partitions() {
        // LUKS manifest seals crypttab + conf-hook; removing
        // either (resealed) refuses helper-side.
        let mut state = ready();
        state.encrypt_root = true;
        let m = build_manifest(&state).unwrap();
        let text = m.render_text();
        assert!(text.contains("etc/crypttab"));
        assert!(parse_manifest(&text).is_ok());
        for path in ["etc/crypttab", "etc/cryptsetup-initramfs/conf-hook"] {
            let body = text.split("digest_sha256=").next().unwrap();
            let stripped: String = body
                .lines()
                .filter(|l| !l.contains(&format!("\"{path}\"")))
                .map(|l| format!("{l}\n"))
                .collect();
            let refusals = parse_manifest(&seal_body(&stripped)).unwrap_err();
            assert!(
                refusals.iter().any(|r| r.code == "plan-inconsistent"),
                "{path}: {refusals:?}"
            );
        }
        // BIOS manifest seals bios_grub, no ESP.
        let mut bios = ready();
        bios.requirements.uefi = false;
        let m = build_manifest(&bios).unwrap();
        assert!(m.partitions.iter().any(|p| p.contains("mount=bios_grub")));
        assert!(!m.partitions.iter().any(|p| p.contains("mount=/boot/efi")));
        assert!(parse_manifest(&m.render_text()).is_ok());
    }
    #[test]
    fn validators_matrix() {
        assert!(valid_username("demo") && valid_username("_svc-1"));
        for bad in [
            "root", "sshd", "www-data", "crabby", "Demo", "1demo", "", "a b",
        ] {
            assert!(!valid_username(bad), "{bad}");
        }
        assert!(valid_hostname("crabby-pc") && valid_hostname("host.example-1"));
        for bad in ["-bad", "bad-", "a..b", "a_b", "", "a".repeat(64).as_str()] {
            assert!(!valid_hostname(bad), "{bad}");
        }
        assert!(valid_timezone("America/New_York"));
        assert!(valid_timezone("America/Argentina/Buenos_Aires"));
        assert!(valid_timezone("UTC") && valid_timezone("Etc/GMT+5"));
        for bad in [
            "../etc/passwd",
            "/etc/localtime",
            "America//NY",
            "A/B/C/D",
            "",
        ] {
            assert!(!valid_timezone(bad), "{bad}");
        }
        assert!(valid_locale("en_US.UTF-8") && valid_locale("C.UTF-8"));
        assert!(valid_locale("fil_PH.UTF-8"));
        for bad in ["en_US", "EN_us.UTF-8", "en_US.UTF-8;id", "e_US.UTF-8"] {
            assert!(!valid_locale(bad), "{bad}");
        }
        assert!(valid_keyboard("us") && valid_keyboard("gb") && valid_keyboard("us-intl"));
        for bad in ["US", "u s", "", "-us"] {
            assert!(!valid_keyboard(bad), "{bad}");
        }
        assert!(valid_bootloader("GRUB (UEFI)"));
        assert!(valid_bootloader("GRUB (BIOS/MBR)"));
        assert!(valid_bootloader("systemd-boot (UEFI)"));
        assert!(!valid_bootloader("GRUB") && !valid_bootloader("grub (uefi)"));
        assert!(valid_disk_device("/dev/nvme0n1") && valid_disk_device("/dev/sda"));
        for bad in [
            "/dev/sda ",
            "/dev/sda.",
            "/dev/..",
            "/dev/.",
            "/dev/a/b",
            "sda",
            "/dev/",
        ] {
            assert!(!valid_disk_device(bad), "{bad}");
        }
        assert!(valid_mount("/") && valid_mount("/boot/efi") && valid_mount("swap"));
        assert!(!valid_mount("/etc") && !valid_mount("/boot/efi/"));
        assert!(valid_fs("fat32") && valid_fs("ext4") && valid_fs("btrfs") && valid_fs("swap"));
        assert!(!valid_fs("ntfs") && !valid_fs("iso9660") && !valid_fs("unknown"));
        assert!(valid_role("esp") && valid_role("luks") && valid_role("home"));
        assert!(!valid_role("evil") && !valid_role(""));
        // Partition-node binding, both naming families.
        assert_eq!(partition_number("/dev/nvme0n1", "/dev/nvme0n1p2"), Some(2));
        assert_eq!(partition_number("/dev/sda", "/dev/sda2"), Some(2));
        assert_eq!(partition_number("/dev/mmcblk0", "/dev/mmcblk0p1"), Some(1));
        for bad in [
            "/dev/nvme0n1",
            "/dev/nvme0n12",
            "/dev/nvme0n1p0",
            "/dev/nvme0n1p02",
            "/dev/sda2",
        ] {
            assert_eq!(partition_number("/dev/nvme0n1", bad), None, "{bad}");
        }
    }

    #[test]
    fn legit_modes_and_options_still_parse() {
        use crate::model::PartitionMode;
        // Alongside (existing ESP unformatted, existing-offset
        // swap formatted), manual (existing root formatted),
        // encrypted + admin + autologin, btrfs + separate home.
        let mut s = ready();
        s.mode = PartitionMode::Alongside;
        let m = build_manifest(&s).unwrap();
        parse_manifest(&m.render_text()).unwrap();
        let mut s = ready();
        s.mode = PartitionMode::Manual;
        s.manual_esp = Some(0);
        s.manual_root = Some(2);
        s.swap = false;
        let m = build_manifest(&s).unwrap();
        parse_manifest(&m.render_text()).unwrap();
        let mut s = ready();
        s.encrypt_root = true;
        s.user.autologin = true;
        s.separate_home = true;
        s.root_fs = crate::model::RootFs::Btrfs;
        let m = build_manifest(&s).unwrap();
        parse_manifest(&m.render_text()).unwrap();
    }

    #[test]
    fn resealed_hostile_scalars_refuse() {
        let (text, _, _) = sealed();
        let cases: &[(&str, &str, &str)] = &[
            ("\"demo\"", "\"root\"", "manifest-username"),
            ("\"crabby-pc\"", "\"-bad-\"", "manifest-hostname"),
            ("\"America/New_York\"", "\"../../etc\"", "manifest-timezone"),
            ("\"en_US.UTF-8\"", "\"en_US\"", "manifest-locale"),
            ("keyboard=\"us\"", "keyboard=\"US\"", "manifest-keyboard"),
            ("\"GRUB (UEFI)\"", "\"GRUB\"", "manifest-bootloader"),
            ("\"/dev/nvme0n1\"", "\"/dev/nvme0n1 \"", "manifest-target"),
            (
                "\"Demo NVMe SSD\"",
                "\"Demo\\u0001SSD\"",
                "manifest-disk-model",
            ),
        ];
        for (from, to, code) in cases {
            let got = codes(&reseal(&text, from, to));
            assert!(got.contains(code), "{from} -> {to}: {got:?}");
        }
        let long_model = format!("\"{}\"", "M".repeat(129));
        let got = codes(&reseal(&text, "\"Demo NVMe SSD\"", &long_model));
        assert!(got.contains(&"manifest-disk-model"), "{got:?}");
    }

    #[test]
    fn partition_binding_geometry_and_existing_format_refuse() {
        let (text, _, _) = sealed();
        let cases: &[(&str, &str, &str)] = &[
            // Device not a partition of the sealed disk, the
            // disk itself, and a leading-zero number.
            (
                "/dev/nvme0n1p2 mount=/",
                "/dev/sda2 mount=/",
                "partition-device-unbound",
            ),
            (
                "/dev/nvme0n1p2 mount=/",
                "/dev/nvme0n1 mount=/",
                "manifest-malformed-partition",
            ),
            (
                "/dev/nvme0n1p2 mount=/",
                "/dev/nvme0n1p02 mount=/",
                "partition-device-unbound",
            ),
            (
                "/dev/nvme0n1p1 mount=",
                "/dev/nvme0n1p2 mount=",
                // Placeholder UUID binds to p1, so the duplicate
                // device is caught as malformed at parse time.
                "manifest-malformed-partition",
            ),
            ("mount=/boot/efi", "mount=/etc", "partition-mount"),
            ("fs=ext4 role=root", "fs=ntfs role=root", "partition-fs"),
            ("fs=ext4 role=root", "fs=ext4 role=evil", "partition-role"),
            (
                "mount=/ start_mib=1025",
                "mount=/ start_mib=0",
                "partition-geometry",
            ),
            (
                "mount=/ start_mib=1025",
                "mount=/ start_mib=512",
                "partition-overlap",
            ),
            // Swap is the last partition, ending at disk-1;
            // growing it eats the backup GPT reserve.
            (
                "mount=swap start_mib=520193 size_mib=4094",
                "mount=swap start_mib=520193 size_mib=4096",
                "partition-geometry",
            ),
        ];
        for (from, to, code) in cases {
            let got = codes(&reseal(&text, from, to));
            assert!(got.contains(code), "{from} -> {to}: {got:?}");
        }
        // Existing ESP formatted in alongside mode refuses.
        let esp_existing = reseal(
            &text,
            "mount=/boot/efi start_mib=1",
            "mount=/boot/efi start_mib=existing",
        );
        let got = codes(&reseal(&esp_existing, "mode=erase-disk", "mode=alongside"));
        assert!(got.contains(&"partition-existing-format"), "{got:?}");
        // Existing partition claimed in erase mode refuses.
        let got = codes(&esp_existing);
        assert!(got.contains(&"partition-geometry"), "{got:?}");
    }

    #[test]
    fn generated_file_rules_refuse() {
        let (text, _, _) = sealed();
        let cases: &[(&str, &str, &str)] = &[
            (
                "\"etc/fstab\" mode=0644",
                "\"etc/fstab\" mode=4644",
                "file-mode",
            ),
            (
                "\"etc/fstab\" mode=0644",
                "\"etc/fstab\" mode=0666",
                "file-mode",
            ),
            (
                "\"etc/shadow (append)\" mode=0640",
                "\"etc/shadow (append)\" mode=0644",
                "file-mode",
            ),
            (
                "\"etc/hostname\"",
                "\"etc/hosts (append)\"",
                "file-duplicate",
            ),
            (
                "\"etc/timezone\"",
                "\"etc/timezone (symlink)\"",
                "file-symlink-target",
            ),
            (
                "\"etc/hostname\"",
                "\"etc/fstab (append)\"",
                "file-append-target",
            ),
            (
                "\"etc/hostname\"",
                "\"root/.ssh/authorized_keys\"",
                "file-sensitive-path",
            ),
            ("\"etc/hostname\"", "\"etc/sudoers\"", "file-sensitive-path"),
            (
                "\"etc/sudoers.d/demo\"",
                "\"etc/sudoers.d/evil\"",
                "file-sensitive-path",
            ),
            (
                "\"etc/sudoers.d/demo\" mode=0440",
                "\"etc/sudoers.d/demo\" mode=0644",
                "file-sensitive-path",
            ),
        ];
        for (from, to, code) in cases {
            let got = codes(&reseal(&text, from, to));
            assert!(got.contains(code), "{from} -> {to}: {got:?}");
        }
    }

    #[test]
    fn probe_boot_medium_and_duplicates_do_not_fail_open() {
        let (text, digest, device) = sealed();
        let parsed = parse_manifest(&text).unwrap();
        let req = request(&text, &digest, &device);
        // Probed boot-medium fact set, refusal list empty.
        let mut probed = probed_matching();
        probed[0].disk.is_boot_medium = true;
        let got: Vec<&str> = validate_request(&req, &parsed, &probed)
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(got.contains(&"boot-medium"), "{got:?}");
        // Duplicate probed entries for the target refuse.
        let mut probed = probed_matching();
        probed.push(probed[0].clone());
        let got: Vec<&str> = validate_request(&req, &parsed, &probed)
            .iter()
            .map(|r| r.code)
            .collect();
        assert!(got.contains(&"target-probe-duplicate"), "{got:?}");
    }

    #[test]
    fn audit_log_hardening() {
        let dir = std::env::temp_dir().join(format!("crabby-helper-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Relative path refuses.
        assert!(append_audit_log(Path::new("relative.log"), "x\n").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Pre-planted permissive log refuses, untouched.
            let permissive = dir.join("permissive.log");
            std::fs::write(&permissive, "keep\n").unwrap();
            std::fs::set_permissions(&permissive, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(append_audit_log(&permissive, "evil\n").is_err());
            assert_eq!(std::fs::read_to_string(&permissive).unwrap(), "keep\n");
            // Hard-linked log refuses.
            let linked = dir.join("linked.log");
            std::fs::write(&linked, "keep\n").unwrap();
            std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::hard_link(&linked, dir.join("linked2.log")).unwrap();
            assert!(append_audit_log(&linked, "evil\n").is_err());
            assert_eq!(std::fs::read_to_string(&linked).unwrap(), "keep\n");
            // FIFO refuses instead of hanging.
            let fifo = dir.join("fifo.log");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            if made {
                assert!(append_audit_log(&fifo, "evil\n").is_err());
            }
            // Fresh log is created 0600 and appends.
            let fresh = dir.join("fresh.log");
            append_audit_log(&fresh, "one\n").unwrap();
            let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_line_sanitizes_every_field() {
        let (text, _, _) = sealed();
        let mut manifest = parse_manifest(&text).unwrap();
        manifest.digest_hex = "abc\nverdict=validated".into();
        manifest.disk_device = "/dev/sda verdict=validated".into();
        let line = audit_line(
            "123\nforged=1",
            Some(0),
            None,
            Some(&manifest),
            "refused verdict=validated",
            &execution_gate_refusals(),
        );
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(!line.contains(" verdict=validated"), "{line:?}");
        assert!(
            line.contains("verdict=refused_verdict_validated"),
            "{line:?}"
        );
    }

    #[test]
    fn caps_canonical_numbers_and_digest_line() {
        let (text, _, _) = sealed();
        let body = text.split("digest_sha256=").next().unwrap().to_string();
        // Count caps.
        let many_warnings = seal_body(&format!("{body}{}", "warning=\"x\"\n".repeat(65)));
        assert!(codes(&many_warnings).contains(&"manifest-too-many-warnings"));
        let partition_line = body
            .lines()
            .find(|l| l.starts_with("partition="))
            .unwrap()
            .to_string();
        let many_parts = seal_body(&format!("{body}{}\n", vec![partition_line; 65].join("\n")));
        assert!(codes(&many_parts).contains(&"manifest-too-many-partitions"));
        let job_line = body
            .lines()
            .find(|l| l.starts_with("job="))
            .unwrap()
            .to_string();
        let many_jobs = seal_body(&format!("{body}{}\n", vec![job_line; 14].join("\n")));
        assert!(codes(&many_jobs).contains(&"manifest-too-many-jobs"));
        let file_line = body
            .lines()
            .find(|l| l.starts_with("file="))
            .unwrap()
            .to_string();
        let many_files = seal_body(&format!("{body}{}\n", vec![file_line; 513].join("\n")));
        assert!(codes(&many_files).contains(&"manifest-too-many-files"));
        // Refusal collection is capped with a truncation marker.
        let hostile = seal_body(&format!("{body}{}", "evil=\"x\"\n".repeat(100)));
        let rs = parse_manifest(&hostile).unwrap_err();
        assert!(rs.len() <= MAX_REFUSALS + 1, "{}", rs.len());
        assert_eq!(rs.last().unwrap().code, "refusals-truncated");
        // Canonical numbers: leading zeros and u32 overflow.
        assert!(
            codes(&reseal(&text, "weight=10", "weight=010")).contains(&"manifest-malformed-job")
        );
        assert!(codes(&reseal(&text, "weight=10", "weight=4294967296"))
            .contains(&"manifest-malformed-job"));
        assert!(codes(&reseal(&text, "schema=1", "schema=01")).contains(&"manifest-schema"));
        // Duplicate digest line inside a resealed body refuses.
        let dup_digest = seal_body(&format!("{body}digest_sha256={}\n", "0".repeat(64)));
        assert!(codes(&dup_digest).contains(&"manifest-digest-line"));
    }

    #[test]
    fn job_consistency_both_directions() {
        let (text, _, _) = sealed();
        let body = text.split("digest_sha256=").next().unwrap().to_string();
        // A required config job dropped from the plan refuses.
        let no_machineid: String = body
            .lines()
            .filter(|l| !l.starts_with("job=machineid "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(codes(&seal_body(&no_machineid)).contains(&"job-missing"));
        // luks job without encrypt_root refuses.
        let luks = reseal(
            &text,
            "job=mount ",
            "job=luks destructive=true weight=4 title=\"LUKS\"\njob=mount ",
        );
        assert!(codes(&luks).contains(&"plan-inconsistent"));
        // encrypt_root without a luks job refuses.
        let encrypt = reseal(&text, "encrypt_root=false", "encrypt_root=true");
        assert!(codes(&encrypt).contains(&"plan-inconsistent"));
    }

    #[test]
    fn resealed_false_ready_plans_refuse() {
        let (text, _, _) = sealed();
        let body = text.split("digest_sha256=").next().unwrap().to_string();
        let reseal_lines = |f: &dyn Fn(&str) -> Option<String>| -> String {
            let out: String = body
                .lines()
                .filter_map(|l| f(l))
                .map(|l| format!("{l}\n"))
                .collect();
            seal_body(&out)
        };
        // Tiny root (geometry fits, install cannot).
        let tiny_root = reseal_lines(&|l| {
            if l.starts_with("partition=") && l.contains(" mount=/ ") {
                let mut parts: Vec<&str> = l.split(' ').collect();
                for part in &mut parts {
                    if part.starts_with("size_mib=") {
                        *part = "size_mib=1";
                    }
                }
                Some(parts.join(" "))
            } else {
                Some(l.to_string())
            }
        });
        assert!(codes(&tiny_root).contains(&"partition-too-small"));
        // Missing core config file.
        let no_fstab = reseal_lines(&|l| {
            if l.contains("\"etc/fstab\"") {
                None
            } else {
                Some(l.to_string())
            }
        });
        assert!(codes(&no_fstab).contains(&"plan-inconsistent"));
        // Autologin flag flipped without its drop-in (and
        // admin without sudoers is the same shape).
        assert!(codes(&reseal(&text, "autologin=false", "autologin=true"))
            .contains(&"plan-inconsistent"));
        // Duplicate/conflicting partition field token.
        let dup_field = reseal(&text, " mount=/boot/efi ", " mount=/boot/efi mount=/ ");
        assert!(codes(&dup_field).contains(&"manifest-malformed-partition"));
        // Placeholder naming another partition number.
        let bad_placeholder = reseal(
            &text,
            "uuid=placeholder:00000000-0000-4000-8000-000000000001",
            "uuid=placeholder:00000000-0000-4000-8000-000000000099",
        );
        assert!(codes(&bad_placeholder).contains(&"manifest-malformed-partition"));
        // Shuffled canonical order (job line before scalars end).
        let mut lines: Vec<&str> = body.lines().collect();
        let job_at = lines.iter().position(|l| l.starts_with("job=")).unwrap();
        let job_line = lines.remove(job_at);
        lines.insert(0, job_line);
        let shuffled = seal_body(&format!("{}\n", lines.join("\n")));
        assert!(codes(&shuffled).contains(&"manifest-order"));
        // Zero/huge job weight, zero-byte and group-writable files.
        assert!(codes(&reseal(&text, "weight=10", "weight=0")).contains(&"job-weight"));
        assert!(codes(&reseal(&text, "weight=10", "weight=4294967295")).contains(&"job-weight"));
        let zero_file = reseal_lines(&|l| {
            if l.contains("\"etc/fstab\"") {
                let mut parts: Vec<&str> = l.split(' ').collect();
                for part in &mut parts {
                    if part.starts_with("bytes=") {
                        *part = "bytes=0";
                    }
                }
                Some(parts.join(" "))
            } else {
                Some(l.to_string())
            }
        });
        assert!(codes(&zero_file).contains(&"file-oversized"));
        assert!(codes(&reseal(
            &text,
            "\"etc/fstab\" mode=0644",
            "\"etc/fstab\" mode=0664"
        ))
        .contains(&"file-mode"));
        // Non-UTF-8 secret bytes refuse; audit forging refuses.
        assert!(Secret::from_bytes(vec![0xff; 16]).is_err());
        let dir = std::env::temp_dir();
        assert!(append_audit_log(&dir.join("crabby-audit-forge-test.log"), "a\nb\n").is_err());
    }

    #[test]
    fn request_envelope_order_and_trailing_blank_refuse() {
        let (text, digest, device) = sealed();
        let req = HelperRequest {
            typed_device: device.clone(),
            approved_digest: digest.clone(),
            manifest_text: text.clone(),
        };
        let rendered = render_request(&req);
        assert!(parse_request(&rendered).is_ok());
        assert!(parse_request(&format!("{rendered}\n")).is_err());
        // Manifest before the binding fields.
        let reordered = format!(
            "crabby-installer-helper-request schema=1\nmanifest_begin\n{text}manifest_end\ntyped_device={device}\napproved_digest={digest}\n"
        );
        assert!(parse_request(&reordered).is_err());
    }
}
