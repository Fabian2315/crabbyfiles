//! Windows System Restore / VSS + macOS Time Machine backends.
//!
//! Read-only enumeration only, matching this crate's safety posture:
//! nothing here creates, deletes or applies a restore point.
//!
//! - Windows: `vssadmin list shadows` (shadow copies, needs
//!   elevation) + `reagentc /info` (WinRE status).
//! - macOS: `tmutil destinationinfo`, `tmutil listbackups`
//!   (may need Full Disk Access), `tmutil status`.
//!
//! Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**. Permission
//! failures become `PermissionDenied` providers with the tool's own
//! words — never invented restore points.

use crate::{
    format_unix_utc, now_unix, sane_point_time, sanitize_text, unix_from_ymd_hms, RestorePoint,
    SnapshotKind,
};

/// Cap parsed points: tool output is hostile-sized input.
const MAX_PARSED_POINTS: usize = 4096;
#[cfg(any(windows, target_os = "macos"))]
use crate::{Provider, ProviderKind, ProviderStatus};

// ---------- Windows parsers ----------

/// Parse a vssadmin creation time like "12/15/2026 10:00:00 AM"
/// (also accepts 24h and ISO-ish forms). Treated as UTC for sorting;
/// the label keeps the reported string.
pub fn parse_vss_creation_time(s: &str) -> Option<i64> {
    let s = s.trim();
    // ISO: 2026-12-15 10:00:00 (exact shape, exact length)
    if s.len() == 19 && s.as_bytes().get(4) == Some(&b'-') {
        if s.as_bytes().get(7) != Some(&b'-')
            || !matches!(s.as_bytes().get(10), Some(b' ') | Some(b'T'))
            || s.as_bytes().get(13) != Some(&b':')
            || s.as_bytes().get(16) != Some(&b':')
        {
            return None;
        }
        let num = |a: usize, b: usize| -> Option<i64> {
            let f = s.get(a..b)?;
            if f.bytes().all(|c| c.is_ascii_digit()) {
                f.parse().ok()
            } else {
                None
            }
        };
        return unix_from_ymd_hms(
            num(0, 4)?,
            num(5, 7)? as u32,
            num(8, 10)? as u32,
            num(11, 13)? as u32,
            num(14, 16)? as u32,
            num(17, 19)? as u32,
        );
    }
    // M/D/YYYY h:mm:ss AM|PM (extra tokens refuse)
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    let (date, time) = (parts[0], parts[1]);
    let ampm = parts.get(2).copied().unwrap_or("");
    if !ampm.is_empty() && !ampm.eq_ignore_ascii_case("AM") && !ampm.eq_ignore_ascii_case("PM") {
        return None;
    }
    let dparts: Vec<&str> = date.split('/').collect();
    let tparts: Vec<&str> = time.split(':').collect();
    if dparts.len() != 3 || tparts.len() != 3 || dparts[2].len() != 4 {
        return None;
    }
    let num = |f: &str, min: usize, max: usize| -> Option<i64> {
        if f.len() >= min && f.len() <= max && f.bytes().all(|c| c.is_ascii_digit()) {
            f.parse().ok()
        } else {
            None
        }
    };
    let mo = num(dparts[0], 1, 2)? as u32;
    let d = num(dparts[1], 1, 2)? as u32;
    let y = num(dparts[2], 4, 4)?;
    let mut h = num(tparts[0], 1, 2)? as u32;
    let mi = num(tparts[1], 2, 2)? as u32;
    let sec = num(tparts[2], 2, 2)? as u32;
    if ampm.is_empty() {
        if h > 23 {
            return None;
        }
    } else {
        if !(1..=12).contains(&h) {
            return None;
        }
        if ampm.eq_ignore_ascii_case("PM") && h < 12 {
            h += 12;
        } else if ampm.eq_ignore_ascii_case("AM") && h == 12 {
            h = 0;
        }
    }
    unix_from_ymd_hms(y, mo, d, h, mi, sec)
}

fn is_guid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Parse `vssadmin list shadows`:
/// ```text
/// Contents of shadow copy set ID: {11111111-...}
///    Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM
///       Shadow Copy ID: {22222222-...}
///       Original Volume: (C:)\\?\Volume{...}\
///       Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
///       Originating Machine: DESKTOP-1
///       Service Machine: DESKTOP-1
///       Provider: 'Microsoft Software Shadow Copy provider 1.0'
///       Type: ClientAccessible
///       Attributes: Persistent, Client-accessible, No auto release, Differential
/// ```
/// Note: System Restore points are ClientAccessible shadow copies;
/// vssadmin does not expose the restore-point description, so the
/// label is the creation time + volume, not an invented name.
pub fn parse_vssadmin_shadows(text: &str) -> Vec<RestorePoint> {
    let mut points = Vec::new();
    let mut creation: Option<String> = None;
    let mut creation_conflict = false;
    let mut shadow_id: Option<String> = None;
    let mut original_volume: Option<String> = None;
    let mut seen_volume = false;
    let mut kind = SnapshotKind::Unknown;
    let mut seen_type = false;
    // GUID dedup set: scanning `points` per flush made a
    // hostile 65k-line listing quadratic in the point cap.
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Set-level evidence: the declared "Contained <n>" count
    // must match the Shadow Copy ID lines in that set, or the
    // set's creation time verifies none of its copies (a
    // truncated or padded listing is inconsistent evidence).
    let mut set_expected: Option<u32> = None;
    let mut set_count_conflict = false;
    let mut set_copies = 0usize;
    let mut set_indices: Vec<usize> = Vec::new();
    fn finalize_set(
        points: &mut [RestorePoint],
        indices: &[usize],
        expected: Option<u32>,
        copies: usize,
        conflict: bool,
    ) {
        if conflict || expected.map(|e| e as usize != copies).unwrap_or(false) {
            for &i in indices {
                points[i].verified = false;
            }
        }
    }
    let flush = |points: &mut Vec<RestorePoint>,
                 seen_ids: &mut std::collections::HashSet<String>,
                 creation: &Option<String>,
                 shadow_id: &Option<String>,
                 original_volume: &Option<String>,
                 kind: SnapshotKind|
     -> Option<usize> {
        // Garbage lines are not points: only a GUID-shaped
        // Shadow Copy ID counts, and verified additionally
        // needs a parseable, sane creation time.
        if points.len() >= MAX_PARSED_POINTS {
            return None;
        }
        if let Some(id) = shadow_id.as_ref().filter(|id| is_guid(id)) {
            if !seen_ids.insert(id.to_ascii_lowercase()) {
                return None;
            }
            let created_label: String =
                sanitize_text(creation.as_deref().unwrap_or("unknown time"))
                    .chars()
                    .take(64)
                    .collect();
            let created_unix = creation.as_deref().and_then(parse_vss_creation_time);
            // Only ClientAccessible shadows are System Restore
            // points; other shadow types verify nothing here.
            let verified = kind == SnapshotKind::System
                && created_unix
                    .map(|t| sane_point_time(t, now_unix()))
                    .unwrap_or(false);
            points.push(RestorePoint {
                id: format!("windows-restore:{id}"),
                provider_id: "windows-restore".into(),
                label: match original_volume {
                    Some(v) => format!("Shadow copy of {v} — {created_label}"),
                    None => format!("Shadow copy — {created_label}"),
                },
                created_unix,
                created_label,
                kind,
                size_bytes: None,
                description: "Read from vssadmin list shadows. Restore-point descriptions are not exposed by vssadmin; WinRE/System Restore is authoritative for applying.".into(),
                verified,
                tags: vec!["vss".into()],
            });
            return Some(points.len() - 1);
        }
        None
    };
    for line in text.lines().take(65_536) {
        let line = line.trim();
        // Only the real set header carries the creation time; a
        // stray "creation time:" inside another field must not
        // flush/relabel the copy being read.
        // A new set header ends the previous set: flush its
        // copy and clear its creation time, or a set whose
        // creation line is missing inherits the previous
        // set's time and verifies with the wrong date.
        if line.starts_with("Contents of shadow copy set ID:") {
            if shadow_id.is_some() || set_copies > 0 {
                if let Some(i) = flush(
                    &mut points,
                    &mut seen_ids,
                    &creation,
                    &shadow_id,
                    &original_volume,
                    kind,
                ) {
                    set_indices.push(i);
                }
                finalize_set(
                    &mut points,
                    &set_indices,
                    set_expected,
                    set_copies,
                    set_count_conflict,
                );
                shadow_id = None;
                original_volume = None;
                seen_volume = false;
                kind = SnapshotKind::Unknown;
                seen_type = false;
            }
            creation = None;
            creation_conflict = false;
            set_expected = None;
            set_count_conflict = false;
            set_copies = 0;
            set_indices.clear();
            continue;
        }
        let creation_rest = line
            .strip_prefix("Contained ")
            .and_then(|r| r.split_once(" shadow copies at creation time:"))
            .filter(|(count, _)| {
                // "Contained <n> shadow copies": n is a plain
                // positive count, not free text.
                !count.is_empty()
                    && !(count.len() > 1 && count.starts_with('0'))
                    && count.len() <= 6
                    && count.bytes().all(|b| b.is_ascii_digit())
                    && count.parse::<u32>().map(|n| n >= 1).unwrap_or(false)
            })
            .map(|(count, rest)| (count.parse::<u32>().unwrap_or(0), rest));
        if let Some((declared, rest)) = creation_rest {
            // A new set's creation time arrives before its Shadow
            // Copy ID; flush the previous copy with ITS time first.
            if shadow_id.is_some() || set_copies > 0 {
                if let Some(i) = flush(
                    &mut points,
                    &mut seen_ids,
                    &creation,
                    &shadow_id,
                    &original_volume,
                    kind,
                ) {
                    set_indices.push(i);
                }
                finalize_set(
                    &mut points,
                    &set_indices,
                    set_expected,
                    set_copies,
                    set_count_conflict,
                );
                shadow_id = None;
                original_volume = None;
                seen_volume = false;
                kind = SnapshotKind::Unknown;
                seen_type = false;
                creation = None;
                creation_conflict = false;
                set_expected = None;
                set_count_conflict = false;
                set_copies = 0;
                set_indices.clear();
            }
            // A repeated header declaring a different count is
            // conflicting set evidence.
            match set_expected {
                None => set_expected = Some(declared),
                Some(prev) if prev != declared => set_count_conflict = true,
                _ => {}
            }
            let value = rest.trim().to_string();
            if creation_conflict {
                // Stays cleared: conflicting headers verify nothing.
            } else if let Some(prev) = &creation {
                if *prev != value {
                    creation = None;
                    creation_conflict = true;
                }
            } else {
                creation = Some(value);
            }
        } else if let Some(rest) = line.strip_prefix("Shadow Copy ID:") {
            // A new shadow copy in the same set: flush the previous.
            if let Some(i) = flush(
                &mut points,
                &mut seen_ids,
                &creation,
                &shadow_id,
                &original_volume,
                kind,
            ) {
                set_indices.push(i);
            }
            set_copies += 1;
            let raw = rest.trim();
            shadow_id = raw
                .strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
                .map(str::to_string);
            original_volume = None;
            seen_volume = false;
            kind = SnapshotKind::Unknown;
            seen_type = false;
        } else if let Some(rest) = line.strip_prefix("Original Volume:") {
            // "(C:)\\?\Volume{...}\" -> "C:". A second,
            // different volume for one copy is ambiguous: clear
            // it instead of letting the last line win.
            let rest = rest.trim();
            // Exact "(C:)\\..." shape: trim_start_matches('(')
            // repaired "((C:)" and a missing ')' into volume C:.
            let b = rest.as_bytes();
            let parsed = if b.len() >= 4
                && b[0] == b'('
                && b[1].is_ascii_alphabetic()
                && b[2] == b':'
                && b[3] == b')'
                && (b.len() == 4 || b[4] == b'\\')
            {
                Some(rest[1..3].to_string())
            } else {
                None
            };
            if seen_volume && original_volume != parsed {
                original_volume = None;
            } else if !seen_volume {
                original_volume = parsed;
            }
            seen_volume = true;
        } else if let Some(rest) = line.strip_prefix("Type:") {
            // Same rule for Type: a conflicting duplicate must
            // not upgrade a non-restore shadow to verified.
            let parsed = if rest.trim().eq_ignore_ascii_case("ClientAccessible") {
                SnapshotKind::System
            } else {
                SnapshotKind::Unknown
            };
            if seen_type && kind != parsed {
                kind = SnapshotKind::Unknown;
            } else if !seen_type {
                kind = parsed;
            }
            seen_type = true;
        }
    }
    if let Some(i) = flush(
        &mut points,
        &mut seen_ids,
        &creation,
        &shadow_id,
        &original_volume,
        kind,
    ) {
        set_indices.push(i);
    }
    finalize_set(
        &mut points,
        &set_indices,
        set_expected,
        set_copies,
        set_count_conflict,
    );
    points
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReagentcInfo {
    pub winre_enabled: Option<bool>,
    pub winre_location: Option<String>,
}

/// Parse `reagentc /info`:
/// ```text
/// Windows Recovery Environment (Windows RE) and system reset configuration
///     Windows RE status:         Enabled
///     Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
/// ```
pub fn parse_reagentc_info(text: &str) -> ReagentcInfo {
    let mut info = ReagentcInfo::default();
    let mut seen_status = false;
    let mut seen_location = false;
    for line in text.lines().take(4096) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Windows RE status:") {
            let v = rest.trim().to_ascii_lowercase();
            let parsed = match v.as_str() {
                "enabled" => Some(true),
                "disabled" => Some(false),
                _ => None,
            };
            if seen_status && info.winre_enabled != parsed {
                info.winre_enabled = None;
            } else if !seen_status {
                info.winre_enabled = parsed;
            }
            seen_status = true;
        } else if let Some(rest) = line.strip_prefix("Windows RE location:") {
            let v = rest.trim();
            // A WinRE location ends in Recovery\\WindowsRE; any
            // other path is not a recovery store to report.
            let lower = v.to_ascii_lowercase();
            let vb = v.as_bytes();
            // Local stores only: a drive path or the
            // \\?\GLOBALROOT / \\?\Volume device forms reagentc
            // prints. A UNC/network location (\\server\share or
            // \\?\UNC\...) is not a local WinRE store, however
            // well-formed its tail looks.
            // Body after the recognised prefix: every component
            // must be a real Windows component (non-empty, no
            // ADS colon or invalid chars, no trailing dot/space
            // Windows would strip). \\?\Volume{...} needs a
            // GUID inside the braces, separator right after.
            let body: Option<&str> = if vb.len() >= 3
                && vb[0].is_ascii_alphabetic()
                && vb[1] == b':'
                && (vb[2] == b'\\' || vb[2] == b'/')
            {
                Some(&v[3..])
            } else if lower.starts_with("\\\\?\\globalroot\\") {
                Some(&v["\\\\?\\globalroot\\".len()..])
            } else if lower.starts_with("\\\\?\\volume{") {
                let guid_start = "\\\\?\\volume{".len();
                v[guid_start..].split_once('}').and_then(|(guid, rest)| {
                    (is_guid(guid) && (rest.starts_with('\\') || rest.starts_with('/')))
                        .then_some(&rest[1..])
                })
            } else {
                None
            };
            let body_ok = body.is_some_and(|body| {
                !body.is_empty()
                    && body.split(['\\', '/']).all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && !part.ends_with(['.', ' '])
                            && !part.contains([':', '<', '>', '"', '|', '?', '*'])
                    })
            });
            let parsed = if body_ok
                && v.len() <= 512
                && !v
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
                && (lower.ends_with("\\recovery\\windowsre")
                    || lower.ends_with("/recovery/windowsre"))
            {
                Some(v.to_string())
            } else {
                None
            };
            if seen_location && info.winre_location != parsed {
                info.winre_location = None;
            } else if !seen_location {
                info.winre_location = parsed;
            }
            seen_location = true;
        }
    }
    info
}

// ---------- macOS tmutil parsers ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TmDestination {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub mount_point: Option<String>,
    pub id: Option<String>,
    pub configured: bool,
}

/// Parse `tmutil destinationinfo`:
/// ```text
/// ====================================================
/// Name          : Backup
/// Kind          : Local
/// Mount Point   : /Volumes/Backup
/// ID            : 12345678-1234-1234-1234-1234567890AB
/// ```
/// or "No destinations configured".
pub fn parse_tmutil_destinationinfo(text: &str) -> TmDestination {
    // tmutil prints one banner-separated block per destination.
    // Fields are never assembled across blocks: complementary
    // partial blocks are not one destination. The first
    // complete coherent block is reported whole.
    let mut blocks: Vec<Vec<&str>> = vec![Vec::new()];
    for line in text.lines().take(4096) {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("No destinations configured.")
            || trimmed.eq_ignore_ascii_case("No destinations configured")
        {
            return TmDestination::default();
        }
        if trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'=') {
            blocks.push(Vec::new());
        } else {
            blocks.last_mut().unwrap().push(line);
        }
    }
    let mut first: Option<TmDestination> = None;
    for block in &blocks {
        let dest = parse_tm_destination_block(block);
        if dest.configured {
            return dest;
        }
        if first.is_none()
            && (dest.name.is_some()
                || dest.kind.is_some()
                || dest.mount_point.is_some()
                || dest.id.is_some())
        {
            first = Some(dest);
        }
    }
    first.unwrap_or_default()
}

fn parse_tm_destination_block(lines: &[&str]) -> TmDestination {
    let mut dest = TmDestination::default();
    let mut ambiguous = false;
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let slot = match key.trim() {
            "Name" => &mut dest.name,
            "Kind" => &mut dest.kind,
            "Mount Point" => &mut dest.mount_point,
            "ID" => &mut dest.id,
            _ => continue,
        };
        // An invalid value for a known key is conflicting
        // evidence, not a line to skip: skipping it left a
        // complete block configured beside its own duplicate.
        if value.is_empty()
            || value.len() > 512
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
        {
            ambiguous = true;
            continue;
        }
        if slot.is_some() && slot.as_deref() != Some(value) {
            ambiguous = true;
        } else {
            *slot = Some(value.to_string());
        }
    }
    // Configured needs the whole identity tmutil prints: name,
    // a known Kind, a /Volumes mount point and a GUID-shaped
    // ID, with no conflicting duplicate block. A partial block
    // assembled from stray lines is not a destination.
    dest.configured = !ambiguous
        && dest.name.is_some()
        && dest
            .kind
            .as_deref()
            .map(|k| k.eq_ignore_ascii_case("Local") || k.eq_ignore_ascii_case("Network"))
            .unwrap_or(false)
        && dest
            .mount_point
            .as_deref()
            .map(|m| {
                m.starts_with("/Volumes/")
                    && m.len() > "/Volumes/".len()
                    && !m.ends_with('/')
                    && m.split('/')
                        .skip(1)
                        .all(|part| !part.is_empty() && part != "." && part != "..")
            })
            .unwrap_or(false)
        && dest.id.as_deref().map(is_guid).unwrap_or(false);
    dest
}

/// Parse `tmutil listbackups` paths, e.g.
/// `/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500` or
/// newer APFS form `.../2026-12-15-101500.backup`.
pub fn parse_tmutil_listbackups(text: &str) -> Vec<RestorePoint> {
    let mut points = Vec::new();
    // Bounded scan like every sibling parser: unbounded junk
    // lines must not be scanned (with per-line dedup work)
    // hunting for points. Points past the cap are dropped —
    // fewer claimed backups, never invented ones.
    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in text.lines().take(65_536) {
        if points.len() >= MAX_PARSED_POINTS {
            break;
        }
        let path = line.trim();
        if path.is_empty() || path.len() > 1024 {
            continue;
        }
        // Garbage lines are not backups: an absolute Time Machine
        // path (Backups.backupdb tree or .backup leaf) whose leaf
        // is a real timestamp, with no traversal/control chars.
        // Time Machine destinations mount under /Volumes; a
        // timestamped .backup tree elsewhere (e.g. /tmp) is not
        // a backup, however well-formed its leaf looks.
        if !path.starts_with("/Volumes/")
            || path
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
            || path
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == ".." || part == ".")
        {
            continue;
        }
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let is_backup_leaf = leaf.ends_with(".backup");
        if !is_backup_leaf && !path.split('/').any(|part| part == "Backups.backupdb") {
            continue;
        }
        // APFS/Time Machine volumes are case- and
        // normalization-insensitive by default: a case- or
        // accent-variant spelling is the same backup, not a
        // second verified point.
        let alias_key = crate::snapshot_plan::path_alias_key(path);
        if seen_paths.contains(&alias_key) {
            continue;
        }
        let stamp = leaf.strip_suffix(".backup").unwrap_or(leaf);
        // YYYY-MM-DD-HHMMSS, exact widths, ASCII digits only
        // (byte-length slicing of multibyte input would panic).
        let created_unix = (|| {
            let parts: Vec<&str> = stamp.split('-').collect();
            if parts.len() != 4 {
                return None;
            }
            let num = |f: &str, w: usize| -> Option<i64> {
                if f.len() == w && f.bytes().all(|b| b.is_ascii_digit()) {
                    f.parse().ok()
                } else {
                    None
                }
            };
            let hms = parts[3];
            if hms.len() != 6 || !hms.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            unix_from_ymd_hms(
                num(parts[0], 4)?,
                num(parts[1], 2)? as u32,
                num(parts[2], 2)? as u32,
                num(&hms[0..2], 2)? as u32,
                num(&hms[2..4], 2)? as u32,
                num(&hms[4..6], 2)? as u32,
            )
        })();
        let Some(created) = created_unix else {
            continue;
        };
        let verified = sane_point_time(created, now_unix());
        seen_paths.insert(alias_key);
        points.push(RestorePoint {
            id: format!("time-machine:{path}"),
            provider_id: "time-machine".into(),
            label: format!("Time Machine backup {}", format_unix_utc(created)),
            created_unix,
            created_label: stamp.to_string(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: "Read from tmutil listbackups. Restore via macOS Recovery / Migration Assistant; the backup disk is authoritative.".into(),
            verified,
            tags: vec!["time-machine".into()],
        });
    }
    points
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TmStatus {
    pub running: Option<bool>,
    pub percent: Option<f64>,
}

/// Parse `tmutil status` (old-style plist dict):
/// ```text
/// Backup session status:
/// {
///     ClientID = "com.apple.backupd";
///     Percent = "0.42";
///     Running = 1;
/// }
/// ```
pub fn parse_tmutil_status(text: &str) -> TmStatus {
    let mut status = TmStatus::default();
    let mut seen_running = false;
    let mut seen_percent = false;
    for line in text.lines().take(4096) {
        // Exactly one ';' terminator, as tmutil prints:
        // trim_end_matches(';') repaired ";;", and a missing
        // terminator was accepted. A malformed terminator
        // still counts as the key's evidence (parsed None),
        // so it poisons a duplicate instead of vanishing.
        let trimmed = line.trim();
        let (line, terminated) = match trimmed.strip_suffix(';') {
            Some(l) if !l.ends_with(';') => (l, true),
            _ => (trimmed.trim_end_matches(';'), false),
        };
        if let Some((key, value)) = line.split_once('=') {
            let raw_value = value.trim();
            let quoted = raw_value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'));
            // Old-style plist shapes tmutil prints: Running is
            // a bare integer, Percent a quoted string. The
            // opposite spelling is not tmutil evidence.
            let value = quoted.unwrap_or(raw_value);
            match key.trim() {
                "Running" => {
                    let parsed = match (terminated && quoted.is_none(), value) {
                        (true, "1") => Some(true),
                        (true, "0") => Some(false),
                        _ => None,
                    };
                    if seen_running && status.running != parsed {
                        status.running = None;
                    } else if !seen_running {
                        status.running = parsed;
                    }
                    seen_running = true;
                }
                // Strict decimal fraction in 0..=1: NaN/inf,
                // exponents, signs and out-of-range values are
                // not percents (never clamped into plausibility).
                "Percent" => {
                    let parsed = if terminated {
                        quoted.and_then(parse_percent_fraction)
                    } else {
                        None
                    };
                    if seen_percent && status.percent != parsed {
                        status.percent = None;
                    } else if !seen_percent {
                        status.percent = parsed;
                    }
                    seen_percent = true;
                }
                _ => {}
            }
        }
    }
    status
}

fn parse_percent_fraction(value: &str) -> Option<f64> {
    let (int, frac) = match value.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (value, None),
    };
    if int.is_empty()
        || int.len() > 2
        || (int.len() > 1 && int.starts_with('0'))
        || !int.bytes().all(|b| b.is_ascii_digit())
        || frac
            .map(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false)
    {
        return None;
    }
    let p: f64 = value.parse().ok()?;
    if (0.0..=1.0).contains(&p) {
        Some(p)
    } else {
        None
    }
}

// ---------- execution ----------

/// Run a system tool with bounded output and a deadline.
/// Callers pass absolute system paths: a bare name would resolve
/// through PATH/cwd search order, where a planted
/// `vssadmin.exe`/`tmutil` could execute instead. Output past
/// the cap is drained and discarded (the parsers cap points
/// anyway); a tool that hangs is killed at the deadline.
#[allow(dead_code)]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    use std::io::Read;
    const CAP: usize = 4 * 1024 * 1024;
    const DEADLINE_SECS: u64 = 30;
    let mut child = std::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {prog}: {e}"))?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < CAP {
                                let keep = (CAP - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..keep]);
                            }
                        }
                    }
                }
            }
            buf
        })
    };
    let out_thread = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err_thread = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(DEADLINE_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{prog} {}: timed out after {DEADLINE_SECS}s",
                        args.join(" ")
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(format!("could not wait for {prog}: {e}")),
        }
    };
    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).to_string();
    if status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).to_string();
        let msg = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };
        let first: String = sanitize_text(msg.lines().next().unwrap_or("").trim())
            .chars()
            .take(256)
            .collect();
        Err(format!("{prog} {}: {first}", args.join(" ")))
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn looks_like_permission_denied(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("permission")
        || lower.contains("access denied")
        || lower.contains("administrator")
        || lower.contains("not authorized")
        || lower.contains("full disk access")
        || lower.contains("operation not permitted")
}

#[cfg(windows)]
pub(crate) fn detect_windows_restore(points: &mut Vec<RestorePoint>) -> Provider {
    let winre = run_capture(r"C:\Windows\System32\reagentc.exe", &["/info"])
        .map(|t| parse_reagentc_info(&t))
        .unwrap_or_default();
    let winre_note = match winre.winre_enabled {
        Some(true) => " WinRE is enabled (reagentc /info).",
        Some(false) => " WinRE is DISABLED (reagentc /info) — recovery boot may not work.",
        None => "",
    };
    match run_capture(r"C:\Windows\System32\vssadmin.exe", &["list", "shadows"]) {
        Ok(text) => {
            let mut found = parse_vssadmin_shadows(&text);
            let count = found.len();
            points.append(&mut found);
            Provider {
                kind: ProviderKind::WindowsRestore,
                status: ProviderStatus::Available,
                detail: format!(
                    "Enumerated {count} shadow cop{} via vssadmin list shadows (unverified on hardware).{winre_note}",
                    if count == 1 { "y" } else { "ies" }
                ),
                executable: Some("vssadmin".into()),
                store_path: winre.winre_location,
            }
        }
        Err(e) => Provider {
            kind: ProviderKind::WindowsRestore,
            status: if looks_like_permission_denied(&e) {
                ProviderStatus::PermissionDenied
            } else {
                ProviderStatus::NotConfigured
            },
            detail: format!(
                "Shadow copies could not be enumerated ({e}). vssadmin needs administrator rights; no points are claimed.{winre_note}"
            ),
            executable: Some("vssadmin".into()),
            store_path: winre.winre_location,
        },
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn detect_time_machine(points: &mut Vec<RestorePoint>) -> Provider {
    let dest = run_capture("/usr/bin/tmutil", &["destinationinfo"])
        .map(|t| parse_tmutil_destinationinfo(&t))
        .unwrap_or_default();
    if !dest.configured {
        return Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::NotConfigured,
            detail: "No Time Machine destination is configured (tmutil destinationinfo). No backups are claimed.".into(),
            executable: Some("tmutil".into()),
            store_path: None,
        };
    }
    let status = run_capture("/usr/bin/tmutil", &["status"])
        .map(|t| parse_tmutil_status(&t))
        .unwrap_or_default();
    let running_note = match (status.running, status.percent) {
        (Some(true), Some(p)) => format!(" A backup is running ({:.0}%).", p * 100.0),
        (Some(true), None) => " A backup is currently running.".into(),
        _ => String::new(),
    };
    match run_capture("/usr/bin/tmutil", &["listbackups"]) {
        Ok(text) => {
            let mut found = parse_tmutil_listbackups(&text);
            let count = found.len();
            points.append(&mut found);
            Provider {
                kind: ProviderKind::TimeMachine,
                status: ProviderStatus::Available,
                detail: format!(
                    "Destination {} via tmutil; {count} backup(s) listed (unverified on hardware).{running_note}",
                    dest.name.as_deref().map(sanitize_text).as_deref().unwrap_or("(unnamed)")
                ),
                executable: Some("tmutil".into()),
                store_path: dest.mount_point,
            }
        }
        Err(e) => Provider {
            kind: ProviderKind::TimeMachine,
            status: if looks_like_permission_denied(&e) {
                ProviderStatus::PermissionDenied
            } else {
                ProviderStatus::NotConfigured
            },
            detail: format!(
                "Time Machine destination {} is configured but backups could not be listed ({e}). Listing usually needs Full Disk Access; no backups are claimed.{running_note}",
                dest.name.as_deref().map(sanitize_text).as_deref().unwrap_or("(unnamed)")
            ),
            executable: Some("tmutil".into()),
            store_path: dest.mount_point,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vssadmin_fixture() {
        let text = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Contents of shadow copy set ID: {11111111-2222-3333-4444-555555555555}
   Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM
      Shadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}
      Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\
      Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1
      Originating Machine: DESKTOP-1
      Service Machine: DESKTOP-1
      Provider: 'Microsoft Software Shadow Copy provider 1.0'
      Type: ClientAccessible
      Attributes: Persistent, Client-accessible, No auto release, Differential

Contents of shadow copy set ID: {22222222-3333-4444-5555-666666666666}
   Contained 1 shadow copies at creation time: 12/10/2026 11:30:00 PM
      Shadow Copy ID: {BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}
      Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\
      Type: ClientAccessible
";
        let points = parse_vssadmin_shadows(text);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].provider_id, "windows-restore");
        assert!(points[0].label.contains("C:"), "{}", points[0].label);
        assert!(points[0].created_unix.is_some());
        // PM handling: second point is 5 days earlier, 23:30.
        assert!(points[0].created_unix > points[1].created_unix);
        assert_eq!(
            parse_vss_creation_time("12/15/2026 12:00:00 AM"),
            unix_from_ymd_hms(2026, 12, 15, 0, 0, 0)
        );
        assert_eq!(
            parse_vss_creation_time("12/15/2026 12:00:00 PM"),
            unix_from_ymd_hms(2026, 12, 15, 12, 0, 0)
        );
        assert!(parse_vssadmin_shadows("No items found that satisfy the query.").is_empty());
        // Garbage shadow IDs / dates are not verified points.
        let garbage = "Shadow Copy ID: not-a-guid\nType: ClientAccessible\n";
        assert!(parse_vssadmin_shadows(garbage).is_empty());
        let undated = "Shadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\n";
        let pts = parse_vssadmin_shadows(undated);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified);
        assert_eq!(parse_vss_creation_time("2/30/2026 10:00:00 AM"), None);
        assert_eq!(parse_vss_creation_time("12/15/2026 13:00:00 PM"), None);
        assert_eq!(parse_vss_creation_time("12/15/2026 10:00:00 XM"), None);
        assert_eq!(parse_vss_creation_time("2026-02-30 10:00:00"), None);
    }

    #[test]
    fn reagentc_fixture() {
        let text = "\
Windows Recovery Environment (Windows RE) and system reset configuration
Information:

    Windows RE status:         Enabled
    Windows RE location:       \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE
    Boot Configuration Data (BCD) identifier:  {12345678-1234-1234-1234-1234567890ab}
";
        let info = parse_reagentc_info(text);
        assert_eq!(info.winre_enabled, Some(true));
        assert!(info.winre_location.unwrap().contains("WindowsRE"));
        assert_eq!(
            parse_reagentc_info("    Windows RE status:         Disabled\n").winre_enabled,
            Some(false)
        );
    }

    #[test]
    fn tmutil_fixtures() {
        let dest = parse_tmutil_destinationinfo(
            "====================================================\nName          : Backup\nKind          : Local\nMount Point   : /Volumes/Backup\nID            : 12345678-1234-1234-1234-1234567890AB\n",
        );
        assert!(dest.configured);
        assert_eq!(dest.name.as_deref(), Some("Backup"));
        assert_eq!(dest.mount_point.as_deref(), Some("/Volumes/Backup"));
        assert!(!parse_tmutil_destinationinfo("No destinations configured.").configured);

        let points = parse_tmutil_listbackups(
            "/Volumes/Backup/Backups.backupdb/MyMac/2026-12-14-101500\n/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500.backup\n",
        );
        assert_eq!(points.len(), 2);
        assert!(points[1].created_unix > points[0].created_unix);
        assert_eq!(points[0].provider_id, "time-machine");

        let status = parse_tmutil_status(
            "Backup session status:\n{\n    Percent = \"0.42\";\n    Running = 1;\n}\n",
        );
        assert_eq!(status.running, Some(true));
        assert_eq!(status.percent, Some(0.42));
        assert_eq!(
            parse_tmutil_status("{\n    Running = 0;\n}").running,
            Some(false)
        );
        // Garbage backup lines skipped; percent clamped/sane.
        assert!(parse_tmutil_listbackups("garbage\nnot a path\n/Volumes/B/nope\n").is_empty());
        assert_eq!(parse_tmutil_status("Percent = \"NaN\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"inf\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"42\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"-1\";").percent, None);
        assert!(!parse_tmutil_destinationinfo("Name          :\nMount Point   :\n").configured);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn tm_multibyte_stamp_does_not_panic() {
        assert!(parse_tmutil_listbackups(
            "/Volumes/B/Backups.backupdb/Mac/2026-12-15-\u{20ac}\u{20ac}\n"
        )
        .is_empty());
        assert!(parse_tmutil_listbackups("/tmp/2026-12-15-101500\n").is_empty());
        assert!(
            parse_tmutil_listbackups("/Volumes/B/Backups.backupdb/../2026-12-15-101500\n")
                .is_empty()
        );
    }

    #[test]
    fn conflicting_duplicates_never_upgrade() {
        // Second Type line must not upgrade a rollback shadow.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nOriginal Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\nOriginal Volume: (D:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\nType: DataVolumeRollback\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "conflicting Type verifies nothing");
        assert!(!pts[0].label.contains("D:"), "{}", pts[0].label);
        // Conflicting creation headers clear the time.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nContained 1 shadow copies at creation time: 12/10/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].created_unix, None);
        assert!(!pts[0].verified);
        // A stray creation-time phrase in another field is ignored,
        // and GUID case does not duplicate a copy.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nProvider: 'x creation time: 1/1/2020 1:00:00 AM'\nType: ClientAccessible\nShadow Copy ID: {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1, "same GUID, different case");
        assert!(pts[0].created_unix.is_some());
        // WinRE location must be a WindowsRE path.
        assert_eq!(
            parse_reagentc_info("Windows RE location:       C:\\evil\\payload\n").winre_location,
            None
        );
        // Destination needs Kind + /Volumes mount; .backup tree
        // outside /Volumes is not a Time Machine backup.
        assert!(!parse_tmutil_destinationinfo(
            "Name : Backup\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        assert!(!parse_tmutil_destinationinfo(
            "Name : Backup\nKind : Local\nMount Point : /tmp/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        assert!(parse_tmutil_listbackups("/tmp/Backup/2026-12-15-101500.backup\n").is_empty());
        assert_eq!(
            parse_tmutil_listbackups("/Volumes/Backup/2026-12-15-101500.backup\n").len(),
            1
        );
    }

    #[test]
    fn set_header_and_count_and_paths_strict() {
        // A new set header without its own creation line must
        // not inherit the previous set's time (verified with a
        // wrong date), and a non-numeric/zero contained count
        // is not a set header at all.
        let text = "Contents of shadow copy set ID: {11111111-2222-3333-4444-555555555555}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\nContents of shadow copy set ID: {22222222-3333-4444-5555-666666666666}\nShadow Copy ID: {BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[1].created_unix, None, "no inherited time");
        assert!(!pts[1].verified);
        for bad in ["Contained 0 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n",
                    "Contained banana shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n"] {
            let pts = parse_vssadmin_shadows(bad);
            assert!(pts.iter().all(|p| !p.verified), "{bad}");
        }
        // Relative/traversal WinRE and Time Machine paths are
        // not stores, however well-formed the tail looks.
        assert_eq!(
            parse_reagentc_info("Windows RE location: evil\\Recovery\\WindowsRE\n").winre_location,
            None
        );
        assert!(!parse_tmutil_destinationinfo(
            "Name : B\nKind : Local\nMount Point : /Volumes/../tmp/B\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        // Empty path components do not mint a second backup.
        assert_eq!(
            parse_tmutil_listbackups(
                "/Volumes/B/2026-12-15-101500.backup\n/Volumes/B//2026-12-15-101500.backup\n"
            )
            .len(),
            1
        );
    }

    #[test]
    fn vss_and_reagentc_strict() {
        let bad = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {{{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}}\nType: ClientAccessible\n";
        assert!(parse_vssadmin_shadows(bad).is_empty());
        let other_type = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: DataVolumeRollback\n";
        let pts = parse_vssadmin_shadows(other_type);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified);
        assert_eq!(
            parse_reagentc_info("Windows RE status: EnabledXYZ\n").winre_enabled,
            None
        );
        assert!(!parse_tmutil_destinationinfo("Name : Backup\n").configured);
    }

    #[test]
    fn tmutil_listbackups_scan_is_bounded() {
        // Every sibling parser caps lines scanned; this one
        // scanned unbounded hostile text (with a quadratic
        // dedup) hunting for points past any amount of junk.
        // Dropping points past the cap is the safe direction:
        // fewer claimed backups, never invented ones.
        let mut text = "junk\n".repeat(70_000);
        text.push_str("/Volumes/Backup/2026-12-15-101500.backup\n");
        assert!(parse_tmutil_listbackups(&text).is_empty());
    }

    #[test]
    fn proof33_tm_case_dedup_and_reagentc_local_only() {
        assert_eq!(parse_tmutil_listbackups(
            "/Volumes/Backup/2026-12-15-101500.backup\n/Volumes/backup/2026-12-15-101500.backup\n").len(), 1);
        for loc in [
            r"\\server\share\Recovery\WindowsRE",
            r"\\?\UNC\server\share\Recovery\WindowsRE",
        ] {
            let info = parse_reagentc_info(&format!("Windows RE location: {loc}\n"));
            assert_eq!(info.winre_location, None, "{loc}");
        }
        assert!(parse_reagentc_info(
            r"Windows RE location: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE"
        )
        .winre_location
        .is_some());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_tm_destination_not_assembled_across_blocks() {
        // Complementary partial blocks separated by the tmutil
        // banner are two destinations, not one assembled identity.
        let assembled = "====================================================\nName : Backup\nKind : Local\n====================================================\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(!parse_tmutil_destinationinfo(assembled).configured);
        // Two complete blocks: the first coherent destination is
        // reported whole, never merged with the second.
        let two = "====================================================\nName : First\nKind : Local\nMount Point : /Volumes/First\nID : 12345678-1234-1234-1234-1234567890AB\n====================================================\nName : Second\nKind : Network\nMount Point : /Volumes/Second\nID : 87654321-4321-4321-4321-BA0987654321\n";
        let dest = parse_tmutil_destinationinfo(two);
        assert!(dest.configured);
        assert_eq!(dest.name.as_deref(), Some("First"));
        assert_eq!(dest.mount_point.as_deref(), Some("/Volumes/First"));
        // A partial block before a complete one does not poison it.
        let partial_first = "====================================================\nName : Stray\n====================================================\nName : Real\nKind : Local\nMount Point : /Volumes/Real\nID : 12345678-1234-1234-1234-1234567890AB\n";
        let dest = parse_tmutil_destinationinfo(partial_first);
        assert!(dest.configured);
        assert_eq!(dest.name.as_deref(), Some("Real"));
    }

    #[test]
    fn proof49_vss_contained_count_must_match_copies() {
        let id = |n: char| {
            format!(
                "{{{}-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}",
                n.to_string().repeat(8)
            )
        };
        // Declared 1, two copies listed: set evidence is
        // inconsistent, neither copy verifies on its time.
        let extra = format!(
            "Contents of shadow copy set ID: {{11111111-2222-3333-4444-555555555555}}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\nShadow Copy ID: {}\nType: ClientAccessible\n",
            id('A'),
            id('B')
        );
        let pts = parse_vssadmin_shadows(&extra);
        assert_eq!(pts.len(), 2);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
        // Declared 2, only one copy before the next set: the
        // truncated set verifies nothing; the complete next
        // set still does.
        let truncated = format!(
            "Contents of shadow copy set ID: {{11111111-2222-3333-4444-555555555555}}\nContained 2 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\nContents of shadow copy set ID: {{22222222-3333-4444-5555-666666666666}}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\n",
            id('A'),
            id('B')
        );
        let pts = parse_vssadmin_shadows(&truncated);
        assert_eq!(pts.len(), 2);
        assert!(!pts[0].verified, "{pts:?}");
        assert!(pts[1].created_unix.is_some());
    }

    #[test]
    fn proof49_tm_unicode_alias_is_one_backup() {
        // APFS/Time Machine volumes are normalization-insensitive
        // by default: NFC and NFD spellings are the same backup.
        let text = "/Volumes/caf\u{e9}/2026-12-15-101500.backup\n/Volumes/cafe\u{301}/2026-12-15-101500.backup\n";
        assert_eq!(parse_tmutil_listbackups(text).len(), 1);
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_winmac_format_and_canonical_shapes() {
        let dest = "Name : Back\u{2061}up\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(!parse_tmutil_destinationinfo(dest).configured);
        assert!(
            parse_tmutil_listbackups("/Volumes/Back\u{fff9}up/2026-12-15-101500.backup\n")
                .is_empty()
        );
        assert_eq!(parse_tmutil_status("Running = \"1\";\n").running, None);
        assert_eq!(parse_tmutil_status("Percent = 0.42;\n").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"00.42\";\n").percent, None);
        assert_eq!(
            parse_tmutil_status("Percent = \"0.42\";\n").percent,
            Some(0.42)
        );
        let loc = parse_reagentc_info(
            "Windows RE location: C:\\\\evil\u{2061}\\\\Recovery\\\\WindowsRE\n",
        );
        assert_eq!(loc.winre_location, None);
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_reagentc_location_shape() {
        // \\?\Volume{...} was prefix-matched with no GUID
        // check, and empty/ADS/trailing-dot components were
        // accepted in a WinRE store path.
        for loc in [
            r"\\?\Volume{garbage}\Recovery\WindowsRE",
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}extra\Recovery\WindowsRE",
            r"C:\\evil\\Recovery\WindowsRE",
            r"C:\foo:bar\Recovery\WindowsRE",
            r"C:\foo.\Recovery\WindowsRE",
            r"C:\foo \Recovery\WindowsRE",
        ] {
            assert_eq!(
                parse_reagentc_info(&format!("Windows RE location: {loc}\n")).winre_location,
                None,
                "{loc}"
            );
        }
        assert!(parse_reagentc_info(
            r"Windows RE location: \\?\Volume{12345678-1234-1234-1234-1234567890ab}\Recovery\WindowsRE"
        )
        .winre_location
        .is_some());
    }

    #[test]
    fn proof144_tm_invalid_duplicate_poisons_and_status_semicolon() {
        // A duplicate destination field with an empty/format
        // value was skipped before the ambiguity check, so a
        // complete block stayed configured beside its own
        // conflicting duplicate.
        let good = "Name : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(parse_tmutil_destinationinfo(good).configured);
        for dup in ["Name :\n", "Name : Bad\u{2061}\n", "Kind :\n"] {
            assert!(
                !parse_tmutil_destinationinfo(&format!("{good}{dup}")).configured,
                "{dup:?}"
            );
        }
        // tmutil prints exactly one ';' per entry:
        // trim_end_matches(';') repaired ";;" and a missing
        // terminator was accepted too.
        assert_eq!(parse_tmutil_status("Running = 1;;\n").running, None);
        assert_eq!(parse_tmutil_status("Running = 1\n").running, None);
        assert_eq!(parse_tmutil_status("Running = 1;\n").running, Some(true));
    }

    #[test]
    fn proof144_vss_volume_and_count_spelling() {
        // "((C:)" / "(C:" were repaired into volume C:, and a
        // leading-zero contained count verified a set.
        for vol in [
            "((C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\",
            "(C:",
        ] {
            let text = format!(
                "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}\nOriginal Volume: {vol}\nType: ClientAccessible\n"
            );
            let pts = parse_vssadmin_shadows(&text);
            assert_eq!(pts.len(), 1);
            assert!(!pts[0].label.contains("C:"), "{vol} -> {}", pts[0].label);
        }
        let text = "Contained 001 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
    }
}
