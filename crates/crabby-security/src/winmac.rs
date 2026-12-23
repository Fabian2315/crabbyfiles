//! Windows + macOS security probes.
//!
//! Read-only, like the Linux probes: each check names its evidence
//! (the exact tool + field) and returns [`Status::Unknown`] when the
//! tool cannot answer (no admin rights, tool missing, unparseable
//! output) instead of upgrading silence to "protected".
//!
//! - Windows: firewall via `netsh advfirewall show allprofiles`,
//!   malware via Defender `Get-MpComputerStatus` (PowerShell),
//!   disk encryption via `manage-bde -status` (BitLocker, needs
//!   elevation), updates via `Get-HotFix` recency.
//! - macOS: firewall via `socketfilterfw --getglobalstate`,
//!   FileVault via `fdesetup status`, SIP via `csrutil status`,
//!   Gatekeeper via `spctl --status`, updates via
//!   `softwareupdate --history` + automatic-check preference.
//!
//! Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**.

use crate::{Category, Check, Status};

// ---------- pure parsers -> checks ----------

fn kv_fields(text: &str) -> Vec<(String, String)> {
    // "Key : Value" (PowerShell Format-List) and "Key: Value".
    bounded(text)
        .lines()
        .take(10_000)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() || k.len() > 64 {
                return None;
            }
            Some((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    // Duplicate keys with different values are ambiguous tool
    // output; report the field as unreadable, not first-wins.
    let mut found: Option<&str> = None;
    for (k, v) in fields {
        if k.eq_ignore_ascii_case(key) {
            match found {
                None => found = Some(v.as_str()),
                Some(prev) if prev != v.as_str() => return None,
                _ => {}
            }
        }
    }
    found
}

/// Tool output past this bound is unread evidence, not absent
/// evidence: parsers must refuse (Unknown) rather than judge a
/// truncated prefix as the complete output (proof87).
const MAX_TOOL_TEXT: usize = 1024 * 1024;

fn oversized_unknown(id: &'static str, cat: Category, title: &str, evidence: &str) -> Check {
    Check::new(
        id,
        cat,
        title.to_string(),
        Status::Unknown,
        "The tool output exceeds the bounded parse limit, so the state past the cap is not verified.",
        evidence.to_string(),
        None,
    )
}

fn bounded(text: &str) -> &str {
    // Parsers are pure but must not scan unbounded hostile text.
    let mut end = text.len().min(MAX_TOOL_TEXT);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Exact state line (trimmed, lowercased, optional trailing
/// period): a qualified or quoted mention ("Note: FileVault is
/// On. (example)", "assessments enabled: no") contains the good
/// substring without being the tool's state claim.
fn exact_state_line(text: &str, phrase: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim().trim_end_matches('.').trim();
        line.eq_ignore_ascii_case(phrase)
    })
}

fn truthy(v: Option<&str>) -> Option<bool> {
    match v?.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// `netsh advfirewall show allprofiles` -> firewall check.
pub fn check_from_netsh_profiles(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            "netsh advfirewall show allprofiles",
        );
    }
    let text = bounded(text);
    let mut states: Vec<(String, Option<bool>)> = Vec::new();
    // Evidence past the parse caps is unread, not absent: a
    // profile/state beyond them must bar Protected.
    let mut conflict = text.lines().count() > 1000;
    for line in text.lines().take(1000) {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        if lower.ends_with("profile settings:") {
            states.push((line.trim_end_matches(':').to_string(), None));
        } else if line.starts_with("State") && line[5..].starts_with(char::is_whitespace) {
            if let Some(cur) = states.last_mut() {
                let v = line[5..].trim();
                let value = if v.eq_ignore_ascii_case("ON") {
                    Some(true)
                } else if v.eq_ignore_ascii_case("OFF") {
                    Some(false)
                } else {
                    None
                };
                // Duplicate State lines in one profile are
                // conflicting evidence, not last-wins.
                if cur.1.is_some() {
                    conflict = true;
                }
                cur.1 = value;
            }
        }
    }
    let known: Vec<bool> = states.iter().filter_map(|(_, s)| *s).collect();
    if known.is_empty() {
        return Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Unknown,
            "netsh answered but no profile state could be read (localized output is not parsed yet).",
            "netsh advfirewall show allprofiles",
            Some("Confirm the firewall is on in Windows Security > Firewall & network protection.".into()),
        );
    }
    let summary = states
        .iter()
        .take(8)
        .map(|(name, s)| {
            format!(
                "{} {}",
                crate::sanitize_display(name, 64),
                match s {
                    Some(true) => "ON",
                    Some(false) => "OFF",
                    None => "unknown",
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let exact_profiles = {
        let mut names: Vec<String> = states.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        names.sort();
        names
            == [
                "domain profile settings",
                "private profile settings",
                "public profile settings",
            ]
    };
    if !conflict && exact_profiles && known.len() == states.len() && known.iter().all(|on| *on) {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Protected,
            format!(
                "All firewall profiles are on ({summary}). Individual rules were not inspected."
            ),
            "netsh advfirewall show allprofiles: State ON for every profile",
            None,
        )
    } else if known.iter().any(|on| *on) || known.len() != states.len() {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Attention,
            format!("Some firewall profiles are off ({summary}); traffic on those networks is not filtered."),
            "netsh advfirewall show allprofiles",
            Some("Turn on every profile in Windows Security > Firewall & network protection.".into()),
        )
    } else {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::AtRisk,
            format!("The firewall is off on every profile ({summary})."),
            "netsh advfirewall show allprofiles: State OFF",
            Some("Turn the firewall on now in Windows Security.".into()),
        )
    }
}

/// PowerShell `Get-MpComputerStatus | Format-List ...` -> malware check.
/// This reports Defender's own state; it never claims "clean".
pub fn check_from_defender_status(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT || text.lines().count() > 10_000 {
        return oversized_unknown(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            "powershell Get-MpComputerStatus",
        );
    }
    let fields = kv_fields(text);
    let av = truthy(field(&fields, "AntivirusEnabled"));
    let rt = truthy(field(&fields, "RealTimeProtectionEnabled"));
    let service = truthy(field(&fields, "AMServiceEnabled"));
    // Canonical decimal only: "+0"/"0001"/"1.0" is not
    // Format-List output and must not verify as fresh.
    let sig_age = field(&fields, "AntivirusSignatureAge").and_then(|v| {
        (!v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v.len() == 1 || !v.starts_with('0')))
        .then(|| v.parse::<u64>().ok())
        .flatten()
    });
    let sig_updated_raw = field(&fields, "AntivirusSignatureLastUpdated").unwrap_or("");
    let sig_updated = crate::sanitize_display(sig_updated_raw, 64);
    if av.is_none() && rt.is_none() && service.is_none() {
        return Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::Unknown,
            "Defender status could not be read (Get-MpComputerStatus returned no recognised fields; another antivirus may be registered instead).",
            "powershell Get-MpComputerStatus",
            Some("Check Windows Security > Virus & threat protection.".into()),
        );
    }
    let evidence = format!(
        "Get-MpComputerStatus: AntivirusEnabled={:?} RealTimeProtectionEnabled={:?} signatures {}",
        av,
        rt,
        if sig_updated.is_empty() {
            "unknown".into()
        } else {
            format!("updated {sig_updated}")
        }
    );
    if av == Some(true) && rt == Some(true) && service == Some(true) {
        if sig_age.is_none() {
            Check::new(
                "malware-scan",
                Category::MalwareScan,
                "Malware protection (Microsoft Defender)",
                Status::Attention,
                "Defender antivirus and real-time protection are on, but signature age could not be read, so freshness is not verified.",
                evidence,
                Some("Update Defender signatures in Windows Security.".into()),
            )
        } else if sig_age.map(|d| d > 7).unwrap_or(false) {
            Check::new(
                "malware-scan",
                Category::MalwareScan,
                "Malware protection (Microsoft Defender)",
                Status::Attention,
                format!(
                    "Defender antivirus and real-time protection are on, but signatures are {} day(s) old.",
                    sig_age.unwrap_or(0)
                ),
                evidence,
                Some("Update Defender signatures in Windows Security.".into()),
            )
        } else {
            Check::new(
                "malware-scan",
                Category::MalwareScan,
                "Malware protection (Microsoft Defender)",
                Status::Protected,
                "Defender antivirus and real-time protection report on. That is Defender's own status, not a guarantee the system is clean.",
                evidence,
                None,
            )
        }
    } else {
        Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::AtRisk,
            "Defender antivirus or real-time protection reports OFF.",
            evidence,
            Some(
                "Turn on real-time protection in Windows Security > Virus & threat protection."
                    .into(),
            ),
        )
    }
}

/// `manage-bde -status` (all volumes or one) -> disk-encryption check.
pub fn check_from_bitlocker_status(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            "manage-bde -status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Multi-volume output: one decrypted/protection-off volume
    // must not be masked by another volume that is encrypted.
    // Negated/unknown states contain the good substrings
    // ("Not Fully Encrypted", "Protection Unknown"): they are
    // findings, never Protected evidence.
    // Canonical percentage only: "NaN%"/"inf%"/"100.1%"/a missing
    // '%' are incoherent evidence (NaN comparisons are all false,
    // so a naive `< 100.0` check blessed it as complete).
    let pct_partial = lower.match_indices("percentage encrypted:").any(|(i, _)| {
        let rest = lower[i + "percentage encrypted:".len()..].trim_start();
        let Some((token, _)) = rest.split_once('%') else {
            return true;
        };
        let token = token.trim();
        let canonical = {
            let (int, frac) = match token.split_once('.') {
                Some((int, frac)) => (int, Some(frac)),
                None => (token, None),
            };
            !int.is_empty()
                && int.bytes().all(|b| b.is_ascii_digit())
                && (int.len() == 1 || !int.starts_with('0'))
                && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
        };
        !canonical
            || token
                .parse::<f64>()
                .is_ok_and(|v| !v.is_finite() || !(0.0..=100.0).contains(&v) || v < 100.0)
            || token.parse::<f64>().is_err()
    });
    if lower.contains("fully decrypted")
        || lower.contains("protection off")
        || lower.contains("not fully encrypted")
        || lower.contains("protection unknown")
        || lower.contains("conversion status: unknown")
        || lower.contains("encryption method: none")
    {
        return Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Attention,
            "BitLocker protection is off or a volume is decrypted; a removed disk can be read elsewhere.",
            "manage-bde -status",
            Some("Turn on BitLocker for the system drive and back up the recovery key.".into()),
        );
    }
    if pct_partial
        || lower.contains("encryption in progress")
        || lower.contains("used space only")
        || lower.contains("partially encrypted")
    {
        return Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Attention,
            "BitLocker encryption is partial or still in progress on at least one volume.",
            "manage-bde -status",
            Some("Let encryption finish, then confirm protection is on.".into()),
        );
    }
    // Every encrypted volume needs its own Protection On: a
    // second volume with no protection line is unverified.
    if lower.contains("fully encrypted")
        && lower.contains("protection on")
        && lower.matches("fully encrypted").count() == lower.matches("protection on").count()
    {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Protected,
            "BitLocker reports the volume fully encrypted with protection on. Recovery-key backup was not verified.",
            "manage-bde -status: Conversion Status Fully Encrypted, Protection Status Protection On",
            None,
        )
    } else if lower.contains("encryption in progress") || lower.contains("used space only") {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Attention,
            "BitLocker encryption is partial or still in progress.",
            "manage-bde -status",
            Some("Let encryption finish, then confirm protection is on.".into()),
        )
    } else {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Unknown,
            "BitLocker state could not be read (manage-bde usually needs administrator rights).",
            "manage-bde -status",
            Some(
                "Run as administrator or check Settings > Privacy & security > Device encryption."
                    .into(),
            ),
        )
    }
}

/// Latest `InstalledOn` date from `Get-HotFix` JSON-ish output.
/// Accepts ISO dates anywhere in the text (ConvertTo-Json emits
/// "\/Date(...)\/" on old PowerShell and ISO strings on new).
pub fn latest_hotfix_epoch(text: &str) -> Option<i64> {
    if text.len() > MAX_TOOL_TEXT {
        return None;
    }
    // Bind each date to an InstalledOn *value*: the date must
    // follow the key through only a `:`/`=` separator run (JSON
    // `"InstalledOn":"..."`, Format-List `InstalledOn : ...`).
    // A date elsewhere on the line, or after a bare mention of
    // the word in a description, is not install time.
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut best: Option<i64> = None;
    for (key_at, _) in lower.match_indices("installedon") {
        let mut i = key_at + "installedon".len();
        let mut saw_separator = false;
        while i < bytes.len() && matches!(bytes[i], b'"' | b'\'' | b':' | b'=' | b' ' | b'\t') {
            if matches!(bytes[i], b':' | b'=') {
                saw_separator = true;
            }
            i += 1;
        }
        if !saw_separator {
            // Bare form ("InstalledOn 2026-12-01", the shape
            // older fixtures/tool output use) counts only at
            // line start: a bare mention inside a description
            // string is not a field. The date may follow other
            // text on that line, but not cross into the next.
            let line_start = lower[..key_at].rfind('\n').map_or(0, |n| n + 1);
            if !lower[line_start..key_at].trim().is_empty() {
                continue;
            }
            let line_end = lower[i..].find('\n').map_or(bytes.len(), |n| i + n);
            let mut found = None;
            let mut j = i;
            while j + 10 <= line_end {
                let w = &bytes[j..j + 10];
                if w[4] == b'-'
                    && w[7] == b'-'
                    && w[..4].iter().all(|c| c.is_ascii_digit())
                    && (j == 0 || !bytes[j - 1].is_ascii_digit())
                {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
            match found {
                Some(j) => i = j,
                None => continue,
            }
        }
        if i + 10 > bytes.len() {
            continue;
        }
        let b = &bytes[i..i + 10];
        if b[4] != b'-'
            || b[7] != b'-'
            || !b[..4].iter().all(|c| c.is_ascii_digit())
            || !b[5..7].iter().all(|c| c.is_ascii_digit())
            || !b[8..10].iter().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        if i + 10 < bytes.len() && bytes[i + 10].is_ascii_digit() {
            continue;
        }
        let num = |s: &[u8]| s.iter().fold(0i64, |a, c| a * 10 + i64::from(c - b'0'));
        let (y, m, d) = (num(&b[..4]), num(&b[5..7]) as u32, num(&b[8..10]) as u32);
        if !(2000..=2100).contains(&y) || !valid_date(y, m, d) {
            continue;
        }
        let epoch = days_from_civil(y, m, d) * 86_400;
        best = Some(best.map_or(epoch, |cur| cur.max(epoch)));
    }
    best
}

fn valid_date(y: i64, m: u32, d: u32) -> bool {
    if !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    d <= dim[(m - 1) as usize]
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub fn check_from_hotfix(text: &str, now_unix: u64) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            "powershell Get-HotFix",
        );
    }
    match latest_hotfix_epoch(text) {
        Some(epoch) if epoch > now_unix as i64 + 86_400 => Check::new(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            Status::Unknown,
            "The latest installed-hotfix date is in the future, so update freshness is not verified (check the system clock).",
            "powershell Get-HotFix: latest InstalledOn",
            Some("Check the system clock, then run Windows Update.".into()),
        ),
        Some(epoch) => {
            let days = ((now_unix as i64 - epoch).max(0)) / 86_400;
            if days <= 45 {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (Windows Update)",
                    Status::Protected,
                    format!("Most recent installed hotfix is {days} day(s) old. Pending updates were not counted."),
                    "powershell Get-HotFix: latest InstalledOn",
                    None,
                )
            } else {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (Windows Update)",
                    Status::Attention,
                    format!("Most recent installed hotfix is {days} days old; security fixes may be waiting."),
                    "powershell Get-HotFix: latest InstalledOn",
                    Some("Run Windows Update now.".into()),
                )
            }
        }
        None => Check::new(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            Status::Unknown,
            "Installed-update history could not be read, so update freshness is not verified.",
            "powershell Get-HotFix",
            Some("Check Settings > Windows Update.".into()),
        ),
    }
}

/// `socketfilterfw --getglobalstate` -> firewall check.
pub fn check_from_socketfilterfw(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            "socketfilterfw --getglobalstate",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Exact state values: "State = 10" is not "State = 1", and
    // "State = 1junk" / "01" / "2.0" are malformed evidence,
    // not state 1/2. Duplicate State lines are ambiguous.
    let mut state_values: Vec<i64> = Vec::new();
    let mut malformed_state = false;
    for line in lower.lines() {
        let Some((_, v)) = line.split_once("state =") else {
            continue;
        };
        let v = v.trim();
        let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
        let rest = &v[digits.len()..];
        let canonical = !digits.is_empty()
            && (digits.len() == 1 || !digits.starts_with('0'))
            && (rest.is_empty() || rest.starts_with([' ', '\t', ')']));
        match canonical.then(|| digits.parse::<i64>().ok()).flatten() {
            Some(n) => state_values.push(n),
            None => malformed_state = true,
        }
    }
    if state_values.len() > 1 {
        malformed_state = true;
    }
    let state_value = if malformed_state {
        None
    } else {
        state_values.first().copied()
    };
    // Phrase evidence must be the canonical sentence, not a
    // qualified substring ("Firewall is enabled: false").
    let phrase_on = lower.lines().any(|line| {
        let line = line.trim();
        line == "firewall is enabled."
            || line == "firewall is enabled"
            || line.starts_with("firewall is enabled. (")
    });
    let phrase_off = lower.lines().any(|line| {
        let line = line.trim();
        line == "firewall is disabled."
            || line == "firewall is disabled"
            || line.starts_with("firewall is disabled. (")
    });
    let on = !malformed_state && (matches!(state_value, Some(1 | 2)) || phrase_on);
    let off = !malformed_state && (state_value == Some(0) || phrase_off);
    if on && !off {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Protected,
            if state_value == Some(2) {
                "Application Firewall is on and blocking all incoming connections. pf rules were not inspected here."
            } else {
                "Application Firewall is on. Per-app rules and pf were not inspected here."
            },
            "socketfilterfw --getglobalstate",
            None,
        )
    } else if off && !on {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Attention,
            "Application Firewall is off; incoming connections are not filtered by it (pf may still filter, unverified here).",
            "socketfilterfw --getglobalstate: State = 0",
            Some("Turn it on in System Settings > Network > Firewall.".into()),
        )
    } else {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Unknown,
            "Application Firewall state could not be read.",
            "socketfilterfw --getglobalstate",
            Some("Check System Settings > Network > Firewall.".into()),
        )
    }
}

/// `fdesetup status` -> disk-encryption check.
pub fn check_from_fdesetup(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            "fdesetup status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Encryption still running/deferred is not a protected disk
    // even when the headline says On.
    let incomplete = ["in progress", "deferred", "paused", "not yet encrypted"]
        .iter()
        .any(|phrase| lower.contains(phrase));
    if exact_state_line(&lower, "filevault is on")
        && !exact_state_line(&lower, "filevault is off")
        && !incomplete
    {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Protected,
            "FileVault is on. Recovery-key escrow was not verified.",
            "fdesetup status: FileVault is On",
            None,
        )
    } else if exact_state_line(&lower, "filevault is off")
        && !exact_state_line(&lower, "filevault is on")
    {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Attention,
            "FileVault is off; a removed disk can be read elsewhere.",
            "fdesetup status: FileVault is Off",
            Some("Turn on FileVault in System Settings > Privacy & Security.".into()),
        )
    } else {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Unknown,
            "FileVault state could not be read.",
            "fdesetup status",
            Some("Check System Settings > Privacy & Security > FileVault.".into()),
        )
    }
}

/// `csrutil status` -> SIP check (Account category: system integrity).
pub fn check_from_csrutil(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            "csrutil status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    if lower.contains("custom configuration") {
        return Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Attention,
            "SIP reports a custom configuration; some protections may be disabled individually.",
            "csrutil status: custom configuration",
            Some(
                "Review csrutil status output; re-enable SIP fully unless deliberately customized."
                    .into(),
            ),
        );
    }
    if exact_state_line(&lower, "system integrity protection status: enabled")
        && !lower.contains("disabled")
    {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Protected,
            "SIP is enabled; system files and protected locations cannot be modified by ordinary processes.",
            "csrutil status: enabled",
            None,
        )
    } else if lower.contains("disabled") {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::AtRisk,
            "SIP is disabled, so malware or a mistaken command can modify protected system locations.",
            "csrutil status: disabled",
            Some("Re-enable SIP from macOS Recovery (csrutil enable) unless you deliberately turned it off.".into()),
        )
    } else {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Unknown,
            "SIP state could not be read.",
            "csrutil status",
            None,
        )
    }
}

/// `spctl --status` -> Gatekeeper check (AppPermissions category).
pub fn check_from_spctl(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            "spctl --status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    if exact_state_line(&lower, "assessments enabled")
        && !exact_state_line(&lower, "assessments disabled")
    {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::Protected,
            "Gatekeeper assessments are enabled; downloaded apps are checked for signing/notarization. Individual app grants were not enumerated.",
            "spctl --status: assessments enabled",
            None,
        )
    } else if exact_state_line(&lower, "assessments disabled")
        && !exact_state_line(&lower, "assessments enabled")
    {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::AtRisk,
            "Gatekeeper assessments are disabled; unsigned downloaded apps run without the signing check.",
            "spctl --status: assessments disabled",
            Some("Re-enable Gatekeeper in System Settings > Privacy & Security.".into()),
        )
    } else {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::Unknown,
            "Gatekeeper state could not be read.",
            "spctl --status",
            None,
        )
    }
}

/// `softwareupdate --history` table -> updates check. Dates are the
/// trailing MM/DD/YYYY column. Automatic-check preference is reported
/// separately by the caller when known.
pub fn check_from_softwareupdate_history(text: &str, now_unix: u64) -> Check {
    if text.len() > MAX_TOOL_TEXT || text.lines().count() > 10_000 {
        return oversized_unknown(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            "softwareupdate --history",
        );
    }
    let mut latest: Option<i64> = None;
    for token in bounded(text)
        .lines()
        .take(10_000)
        .filter_map(|line| line.split_whitespace().last())
    {
        let parts: Vec<&str> = token.split('/').collect();
        // Canonical MM/DD/YYYY digits only: signed or
        // zero-padded-to-three fields are not tool output.
        let canonical = parts.len() == 3
            && (1..=2).contains(&parts[0].len())
            && (1..=2).contains(&parts[1].len())
            && parts[2].len() == 4
            && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
        if canonical {
            if let (Ok(m), Ok(d), Ok(y)) = (
                parts[0].parse::<u32>(),
                parts[1].parse::<u32>(),
                parts[2].parse::<i64>(),
            ) {
                if (2000..=2100).contains(&y) && valid_date(y, m, d) {
                    let epoch = days_from_civil(y, m, d) * 86_400;
                    latest = Some(latest.map_or(epoch, |cur| cur.max(epoch)));
                }
            }
        }
    }
    match latest {
        Some(epoch) if epoch > now_unix as i64 + 86_400 => Check::new(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            Status::Unknown,
            "The latest installed-update date is in the future, so update freshness is not verified (check the system clock).",
            "softwareupdate --history: latest install date",
            Some("Check the system clock, then check Software Update.".into()),
        ),
        Some(epoch) => {
            let days = ((now_unix as i64 - epoch).max(0)) / 86_400;
            if days <= 45 {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (macOS)",
                    Status::Protected,
                    format!("Most recent installed update is {days} day(s) old. Pending updates were not checked (that needs a network query)."),
                    "softwareupdate --history: latest install date",
                    None,
                )
            } else {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (macOS)",
                    Status::Attention,
                    format!("Most recent installed update is {days} days old; security fixes may be waiting."),
                    "softwareupdate --history: latest install date",
                    Some("Check System Settings > General > Software Update.".into()),
                )
            }
        }
        None => Check::new(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            Status::Unknown,
            "Update history could not be read, so update freshness is not verified.",
            "softwareupdate --history",
            Some("Check System Settings > General > Software Update.".into()),
        ),
    }
}

// ---------- execution ----------

#[cfg(any(windows, target_os = "macos"))]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    // Absolute system-tool paths only (callers pass them), hard
    // timeout, bounded output, cleared environment: a PATH or
    // cwd-planted "powershell"/"spctl" must never run as a
    // security probe.
    let (stdout, code) = crate::run_bounded(std::path::Path::new(prog), args, None, 30)?;
    // Nonzero exit output is error/partial text, not authority.
    if code == Some(0) {
        Ok(stdout)
    } else {
        Err(format!("{prog} exited with code {:?}", code))
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn unknown(id: &'static str, cat: Category, title: &str, why: String, evidence: &str) -> Check {
    Check::new(
        id,
        cat,
        title.to_string(),
        Status::Unknown,
        format!("Could not verify: {why}"),
        evidence.to_string(),
        None,
    )
}

#[cfg(windows)]
pub(crate) fn probe_firewall_windows() -> Check {
    match run_capture(
        r"C:\Windows\System32\netsh.exe",
        &["advfirewall", "show", "allprofiles"],
    ) {
        Ok(text) => check_from_netsh_profiles(&text),
        Err(e) => unknown(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            e,
            "netsh advfirewall show allprofiles",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_updates_windows() -> Check {
    match run_capture(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-HotFix | Select-Object HotFixID,InstalledOn | ConvertTo-Json",
        ],
    ) {
        Ok(text) => check_from_hotfix(&text, crate::now_unix()),
        Err(e) => unknown(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            e,
            "powershell Get-HotFix",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_encryption_windows() -> Check {
    match run_capture(r"C:\Windows\System32\manage-bde.exe", &["-status"]) {
        Ok(text) => check_from_bitlocker_status(&text),
        Err(e) => unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            e,
            "manage-bde -status",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_malware_windows() -> Check {
    match run_capture(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-MpComputerStatus | Format-List AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge",
        ],
    ) {
        Ok(text) => check_from_defender_status(&text),
        Err(e) => unknown("malware-scan", Category::MalwareScan, "Malware protection (Microsoft Defender)", e, "powershell Get-MpComputerStatus"),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_firewall_macos() -> Check {
    match run_capture(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    ) {
        Ok(text) => check_from_socketfilterfw(&text),
        Err(e) => unknown(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            e,
            "socketfilterfw --getglobalstate",
        ),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_updates_macos() -> Check {
    match run_capture("/usr/sbin/softwareupdate", &["--history"]) {
        Ok(text) => check_from_softwareupdate_history(&text, crate::now_unix()),
        Err(e) => unknown(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            e,
            "softwareupdate --history",
        ),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_encryption_macos() -> Check {
    match run_capture("/usr/bin/fdesetup", &["status"]) {
        Ok(text) => check_from_fdesetup(&text),
        Err(e) => unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            e,
            "fdesetup status",
        ),
    }
}

/// Extra macOS checks with no Linux/Windows analogue in this model.
#[cfg(target_os = "macos")]
pub(crate) fn extra_checks_macos() -> Vec<Check> {
    let mut out = Vec::new();
    match run_capture("/usr/bin/csrutil", &["status"]) {
        Ok(text) => out.push(check_from_csrutil(&text)),
        Err(e) => out.push(unknown(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            e,
            "csrutil status",
        )),
    }
    match run_capture("/usr/sbin/spctl", &["--status"]) {
        Ok(text) => out.push(check_from_spctl(&text)),
        Err(e) => out.push(unknown(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            e,
            "spctl --status",
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netsh_firewall_fixture() {
        let on = "Domain Profile Settings:\nState                                 ON\n\nPrivate Profile Settings:\nState                                 ON\n\nPublic Profile Settings:\nState                                 ON\n";
        assert_eq!(check_from_netsh_profiles(on).status, Status::Protected);
        let mixed = on.replace(
            "Public Profile Settings:\nState                                 ON",
            "Public Profile Settings:\nState                                 OFF",
        );
        assert_eq!(check_from_netsh_profiles(&mixed).status, Status::Attention);
        let off = on.replace("ON", "OFF");
        assert_eq!(check_from_netsh_profiles(&off).status, Status::AtRisk);
        assert_eq!(check_from_netsh_profiles("garbage").status, Status::Unknown);
    }

    #[test]
    fn defender_fixture() {
        let good = "\
AMServiceEnabled              : True
AntivirusEnabled              : True
RealTimeProtectionEnabled     : True
AntivirusSignatureAge         : 1
AntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM
";
        assert_eq!(check_from_defender_status(good).status, Status::Protected);
        let stale = good.replace(": 1\n", ": 21\n");
        assert_eq!(check_from_defender_status(&stale).status, Status::Attention);
        let off = good.replace(
            "RealTimeProtectionEnabled     : True",
            "RealTimeProtectionEnabled     : False",
        );
        assert_eq!(check_from_defender_status(&off).status, Status::AtRisk);
        assert_eq!(check_from_defender_status("").status, Status::Unknown);
    }

    #[test]
    fn bitlocker_fixture() {
        let on = "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status:    Protection On\n";
        assert_eq!(check_from_bitlocker_status(on).status, Status::Protected);
        let off =
            "    Conversion Status:    Fully Decrypted\n    Protection Status:    Protection Off\n";
        assert_eq!(check_from_bitlocker_status(off).status, Status::Attention);
        assert_eq!(
            check_from_bitlocker_status(
                "ERROR: An attempt to access a required resource was denied."
            )
            .status,
            Status::Unknown
        );
    }

    #[test]
    fn hotfix_recency_fixture() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let recent = r#"[{"HotFixID":"KB1","InstalledOn":"2026-12-01T00:00:00"}]"#;
        assert_eq!(check_from_hotfix(recent, now).status, Status::Protected);
        let old = r#"[{"HotFixID":"KB1","InstalledOn":"2026-08-01T00:00:00"}]"#;
        assert_eq!(check_from_hotfix(old, now).status, Status::Attention);
        assert_eq!(check_from_hotfix("[]", now).status, Status::Unknown);
    }

    #[test]
    fn macos_checks_fixture() {
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 1)").status,
            Status::Protected
        );
        assert_eq!(
            check_from_socketfilterfw("Firewall is disabled. (State = 0)").status,
            Status::Attention
        );
        assert_eq!(
            check_from_fdesetup("FileVault is On.").status,
            Status::Protected
        );
        assert_eq!(
            check_from_fdesetup("FileVault is Off.").status,
            Status::Attention
        );
        assert_eq!(
            check_from_csrutil("System Integrity Protection status: enabled.").status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil("System Integrity Protection status: disabled.").status,
            Status::AtRisk
        );
        assert_eq!(
            check_from_spctl("assessments enabled").status,
            Status::Protected
        );
        assert_eq!(
            check_from_spctl("assessments disabled").status,
            Status::AtRisk
        );

        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let history = "\
Display Name                                       Version    Date
------------                                       -------    ----
macOS Sonoma 14.7.1                                14.7.1     12/01/2026
XProtectPlistConfigData                            1.0        11/20/2026
";
        assert_eq!(
            check_from_softwareupdate_history(history, now).status,
            Status::Protected
        );
        let stale = history
            .replace("12/01/2026", "01/01/2026")
            .replace("11/20/2026", "01/02/2026");
        assert_eq!(
            check_from_softwareupdate_history(&stale, now).status,
            Status::Attention
        );
        assert_eq!(
            check_from_softwareupdate_history("", now).status,
            Status::Unknown
        );
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn netsh_partial_profiles_not_protected() {
        let text = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(text).status, Status::Protected);
        let full = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n";
        assert_eq!(check_from_netsh_profiles(full).status, Status::Protected);
    }

    #[test]
    fn bitlocker_one_bad_volume_wins() {
        let text =
            "Volume C: Fully Encrypted Protection On\nVolume D: Fully Decrypted Protection Off\n";
        assert_eq!(check_from_bitlocker_status(text).status, Status::Attention);
    }

    #[test]
    fn hotfix_dates_validated_no_panic() {
        assert!(latest_hotfix_epoch("x 2026-02-30 y").is_none());
        assert!(latest_hotfix_epoch("InstalledOn caf\u{e9} 2026-01-15").is_some());
        assert!(latest_hotfix_epoch("Description 2026-01-15").is_none());
        assert!(latest_hotfix_epoch(&"9".repeat(100_000)).is_none());
        assert!(latest_hotfix_epoch("9999-01-01").is_none());
    }

    #[test]
    fn mac_conflicting_states_unknown() {
        assert_eq!(
            check_from_fdesetup("FileVault is On.\nFileVault is Off.").status,
            Status::Unknown
        );
        assert_eq!(
            check_from_spctl("assessments enabled\nassessments disabled").status,
            Status::Unknown
        );
    }

    #[test]
    fn defender_duplicate_field_not_protected() {
        let text = "AntivirusEnabled : True\nAntivirusEnabled : False\nRealTimeProtectionEnabled : True\nAMServiceEnabled : True\nAntivirusSignatureAge : 1\n";
        assert_ne!(check_from_defender_status(text).status, Status::Protected);
    }

    #[test]
    fn hostile_winmac_conflicts_not_protected() {
        let dup = "Domain Profile Settings:\nState OFF\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(dup).status, Status::Protected);
        let fake = "A Profile Settings:\nState ON\nB Profile Settings:\nState ON\nC Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(fake).status, Status::Protected);
        let partial = "Volume C: Fully Encrypted Protection On\nVolume D: Encryption in Progress\n";
        assert_eq!(
            check_from_bitlocker_status(partial).status,
            Status::Attention
        );
        assert_ne!(
            check_from_socketfilterfw("State = 10").status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: enabled (Custom Configuration).\nKext Signing: disabled"
            )
            .status,
            Status::Attention
        );
    }

    #[test]
    fn proof58_bitlocker_negated_unknown_partial_not_protected() {
        for text in [
            "Conversion Status: Not Fully Encrypted\nProtection Status: Protection On\n",
            "Volume C: Fully Encrypted Protection On\nVolume D: Fully Encrypted Protection Unknown\n",
            "Conversion Status: Fully Encrypted\nPercentage Encrypted: 50.0%\nProtection Status: Protection On\n",
        ] {
            assert_ne!(check_from_bitlocker_status(text).status, Status::Protected, "{text}");
        }
    }
    #[test]
    fn proof58_socketfilterfw_malformed_state_token_not_protected() {
        for text in ["State = 1junk", "State = 01", "State = 2.0"] {
            assert_ne!(
                check_from_socketfilterfw(text).status,
                Status::Protected,
                "{text}"
            );
        }
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 1)").status,
            Status::Protected
        );
    }
    #[test]
    fn proof58_hotfix_date_digit_boundaries() {
        assert!(latest_hotfix_epoch("InstalledOn 12026-12-01").is_none());
        assert!(latest_hotfix_epoch("InstalledOn 2026-12-011").is_none());
        assert!(latest_hotfix_epoch("InstalledOn 2026-12-01T00:00:00").is_some());
    }
    #[test]
    fn proof58_softwareupdate_noncanonical_date_not_protected() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        for token in ["+12/+01/+2026", "012/001/02026", "12/01/2026"] {
            let status =
                check_from_softwareupdate_history(&format!("Update 1.0 {token}"), now).status;
            if token == "12/01/2026" {
                assert_eq!(status, Status::Protected);
            } else {
                assert_ne!(status, Status::Protected, "{token}");
            }
        }
    }
    #[test]
    fn proof58_netsh_beyond_line_cap_not_protected() {
        let mut text = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n".to_string();
        for _ in 0..1000 {
            text.push_str("filler\n");
        }
        text.push_str("Public Profile Settings:\nState OFF\n");
        assert_ne!(check_from_netsh_profiles(&text).status, Status::Protected);
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    fn oversized(good: &str, bad_tail: &str) -> String {
        let mut text = good.to_string();
        text.push('\n');
        text.push_str(&"x".repeat(1024 * 1024));
        text.push('\n');
        text.push_str(bad_tail);
        text
    }

    #[test]
    fn proof87_oversized_tool_output_not_protected() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let cases: Vec<Status> = vec![
            check_from_netsh_profiles(&oversized(
                "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n",
                "Public Profile Settings:\nState OFF\n",
            ))
            .status,
            check_from_defender_status(&oversized(
                "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : 1\n",
                "AntivirusEnabled : False\n",
            ))
            .status,
            check_from_bitlocker_status(&oversized(
                "Conversion Status: Fully Encrypted\nPercentage Encrypted: 100.0%\nProtection Status: Protection On\n",
                "Volume D: Fully Decrypted Protection Off\n",
            ))
            .status,
            check_from_socketfilterfw(&oversized(
                "Firewall is enabled. (State = 1)",
                "Firewall is disabled. (State = 0)",
            ))
            .status,
            check_from_fdesetup(&oversized("FileVault is On.", "FileVault is Off.")).status,
            check_from_csrutil(&oversized(
                "System Integrity Protection status: enabled.",
                "System Integrity Protection status: disabled.",
            ))
            .status,
            check_from_spctl(&oversized("assessments enabled", "assessments disabled")).status,
            check_from_hotfix(
                &oversized(
                    "[{\"InstalledOn\":\"2026-12-01T00:00:00\"}]",
                    "[{\"InstalledOn\":\"2027-06-01T00:00:00\"}]",
                ),
                now,
            )
            .status,
            check_from_softwareupdate_history(
                &oversized("Update 1.0 12/01/2026", "Update 2.0 06/01/2027"),
                now,
            )
            .status,
        ];
        for status in cases {
            assert_ne!(status, Status::Protected);
        }
    }

    #[test]
    fn proof87_defender_beyond_line_cap_and_noncanonical_age() {
        let mut text = "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : 1\n".to_string();
        for _ in 0..10_001 {
            text.push_str("Filler : x\n");
        }
        text.push_str("AntivirusEnabled : False\n");
        assert_ne!(check_from_defender_status(&text).status, Status::Protected);
        for age in ["+0", "0001", "1.0"] {
            let text = format!(
                "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : {age}\n"
            );
            assert_ne!(
                check_from_defender_status(&text).status,
                Status::Protected,
                "{age}"
            );
        }
    }

    #[test]
    fn proof87_bitlocker_incoherent_percentage_not_protected() {
        for pct in ["NaN%", "inf%", "100.1%", "100.0", "-0.0%", "0100.0%"] {
            let text = format!(
                "Conversion Status: Fully Encrypted\nPercentage Encrypted: {pct}\nProtection Status: Protection On\n"
            );
            assert_ne!(
                check_from_bitlocker_status(&text).status,
                Status::Protected,
                "{pct}"
            );
        }
    }

    #[test]
    fn proof87_mac_qualified_or_quoted_state_not_protected() {
        assert_ne!(
            check_from_fdesetup("Note: FileVault is On. (example only)").status,
            Status::Protected
        );
        assert_ne!(
            check_from_fdesetup("FileVault is On, but encryption is deferred.").status,
            Status::Protected
        );
        assert_ne!(
            check_from_spctl("assessments enabled: no").status,
            Status::Protected
        );
        assert_ne!(
            check_from_csrutil("Note: System Integrity Protection status: enabled.").status,
            Status::Protected
        );
        assert_ne!(
            check_from_socketfilterfw("Firewall is enabled: false").status,
            Status::Protected
        );
    }

    #[test]
    fn proof87_hotfix_date_bound_to_installedon_value() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let text = "[{\"InstalledOn\":\"2020-01-01T00:00:00\",\"Description\":\"InstalledOn 2026-12-01\"}]";
        assert_ne!(check_from_hotfix(text, now).status, Status::Protected);
    }
}
