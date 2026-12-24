//! Device inventory depth: snapshot diffing, Windows problem-code
//! catalog, duplicate/conflict detection, driver version/date
//! assessment and safe export.
//!
//! Read-only analysis over [`Device`] lists already enumerated.
//! Remediation steps are plans: anything destructive (uninstall,
//! remove, registry edits) is labelled confirmation-required and
//! nothing here executes it.

use std::collections::BTreeMap;

use crate::{Category, Device, Status};

// ---------- snapshot diff ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceChange {
    pub id: String,
    pub name: String,
    /// Human field changes, e.g. `driver: i915 -> xe`.
    pub changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<DeviceChange>,
    pub unchanged: usize,
}

impl InventoryDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} removed, {} changed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged
        )
    }
}

fn opt_label(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| "(none)".into())
}

/// Diff two enumerations by stable device id. Duplicate ids within a
/// snapshot keep the first occurrence (enumeration should not produce
/// them; [`find_duplicates`] reports them separately).
pub fn diff_inventories(before: &[Device], after: &[Device]) -> InventoryDiff {
    let mut old: BTreeMap<&str, &Device> = BTreeMap::new();
    for d in before {
        old.entry(d.id.as_str()).or_insert(d);
    }
    let mut new: BTreeMap<&str, &Device> = BTreeMap::new();
    for d in after {
        new.entry(d.id.as_str()).or_insert(d);
    }
    let mut diff = InventoryDiff::default();
    for (id, d) in &new {
        match old.get(id) {
            None => diff.added.push(format!("{} ({})", d.name, d.id)),
            Some(prev) => {
                let mut changes = Vec::new();
                if prev.name != d.name {
                    changes.push(format!("name: {} -> {}", prev.name, d.name));
                }
                if prev.status != d.status {
                    changes.push(format!(
                        "status: {} -> {}",
                        prev.status.label(),
                        d.status.label()
                    ));
                }
                if prev.driver != d.driver {
                    changes.push(format!(
                        "driver: {} -> {}",
                        opt_label(&prev.driver),
                        opt_label(&d.driver)
                    ));
                }
                if prev.manufacturer != d.manufacturer {
                    changes.push(format!(
                        "manufacturer: {} -> {}",
                        opt_label(&prev.manufacturer),
                        opt_label(&d.manufacturer)
                    ));
                }
                if prev.category != d.category {
                    changes.push(format!(
                        "category: {} -> {}",
                        prev.category.label(),
                        d.category.label()
                    ));
                }
                // Driver version/date properties, when present.
                for key in [
                    "Driver version",
                    "Driver date",
                    "driver_version",
                    "driver_date",
                ] {
                    if prev.property(key) != d.property(key) {
                        changes.push(format!(
                            "{key}: {} -> {}",
                            prev.property(key).unwrap_or("(none)"),
                            d.property(key).unwrap_or("(none)")
                        ));
                    }
                }
                if changes.is_empty() {
                    diff.unchanged += 1;
                } else {
                    diff.changed.push(DeviceChange {
                        id: d.id.clone(),
                        name: d.name.clone(),
                        changes,
                    });
                }
            }
        }
    }
    for (id, d) in &old {
        if !new.contains_key(id) {
            diff.removed.push(format!("{} ({})", d.name, d.id));
        }
    }
    diff.added.sort();
    diff.removed.sort();
    diff.changed.sort_by(|a, b| a.id.cmp(&b.id));
    diff
}

// ---------- duplicates / conflicts ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: String,
    pub device_ids: Vec<String>,
}

/// Find likely duplicates: identical ids, identical sysfs paths, or
/// the same name+category on the same bus with different ids (the
/// classic ghost/duplicate-device symptom). Same-name devices on
/// different buses (two identical USB sticks) are not flagged.
pub fn find_duplicates(devices: &[Device]) -> Vec<DuplicateGroup> {
    let mut out: Vec<DuplicateGroup> = Vec::new();
    let mut by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for d in devices {
        *by_id.entry(d.id.as_str()).or_default() += 1;
    }
    for (id, n) in by_id {
        if n > 1 {
            out.push(DuplicateGroup {
                reason: format!("device id {id} enumerated {n} times"),
                device_ids: vec![id.to_string()],
            });
        }
    }
    let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for d in devices {
        if let Some(p) = d.sysfs_path.as_deref() {
            if !p.is_empty() {
                by_path.entry(p).or_default().push(d.id.as_str());
            }
        }
    }
    for (path, ids) in by_path {
        let mut unique: Vec<&str> = ids.clone();
        unique.sort();
        unique.dedup();
        if unique.len() > 1 {
            out.push(DuplicateGroup {
                reason: format!("same sysfs path {path} claimed by multiple devices"),
                device_ids: unique.iter().map(|s| s.to_string()).collect(),
            });
        }
    }
    let mut by_name: BTreeMap<(String, Category, String), Vec<&str>> = BTreeMap::new();
    for d in devices {
        by_name
            .entry((d.name.to_ascii_lowercase(), d.category, d.bus.clone()))
            .or_default()
            .push(d.id.as_str());
    }
    for ((name, category, bus), ids) in by_name {
        let mut unique: Vec<&str> = ids.clone();
        unique.sort();
        unique.dedup();
        if unique.len() > 1 {
            out.push(DuplicateGroup {
                reason: format!(
                    "{} devices named {name:?} in {} on bus {bus}",
                    unique.len(),
                    category.label()
                ),
                device_ids: unique.iter().map(|s| s.to_string()).collect(),
            });
        }
    }
    out.sort_by(|a, b| a.reason.cmp(&b.reason));
    out
}

// ---------- driver version / date ----------

/// Compare dotted driver versions numerically (`31.0.101.5590`).
/// Non-numeric components compare lexically after numeric ones.
/// Returns `None` when either side has no parseable component.
pub fn compare_driver_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    // Strict dotted-numeric components (optional letter suffix on
    // the last): words, empty components, signs and prefixes are
    // not versions, and nothing is truncated or overflow-zeroed.
    fn parts(v: &str) -> Option<Vec<(String, String)>> {
        // Dotted-numeric only, exactly as written: "1-2"/"1_2" are
        // not the same version as "1.2", and padded text is not
        // silently repaired into a version.
        if v.is_empty() || v.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let comps: Vec<&str> = v.split('.').collect();
        if comps.len() > 16 {
            return None;
        }
        let mut out = Vec::new();
        for (idx, comp) in comps.iter().enumerate() {
            if comp.is_empty() {
                return None;
            }
            let digits: String = comp.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let suffix = &comp[digits.len()..];
            if !suffix.is_empty()
                && (idx + 1 != comps.len() || !suffix.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return None;
            }
            // Canonical numeric form: strip leading zeros so
            // "01" == "1" and huge components compare by
            // (length, lex) instead of overflowing to 0.
            let canon = digits.trim_start_matches('0');
            let canon = if canon.is_empty() { "0" } else { canon };
            out.push((canon.to_string(), suffix.to_ascii_lowercase()));
        }
        Some(out)
    }
    let (pa, pb) = (parts(a)?, parts(b)?);
    for i in 0..pa.len().max(pb.len()) {
        let x = pa
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        let y = pb
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        match x.0.len().cmp(&y.0.len()).then_with(|| x.0.cmp(&y.0)) {
            std::cmp::Ordering::Equal => match x.1.cmp(&y.1) {
                std::cmp::Ordering::Equal => continue,
                other => return Some(other),
            },
            other => return Some(other),
        }
    }
    Some(std::cmp::Ordering::Equal)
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

/// Parse a driver date (`YYYY-MM-DD` or `MM/DD/YYYY`) to epoch days.
pub fn parse_driver_date(text: &str) -> Option<i64> {
    let t = text;
    // Canonical fields only: YYYY-MM-DD or MM/DD/YYYY, zero-padded,
    // no signs, and a real calendar day (Feb 31 is not a date).
    fn num(s: &str, width: usize) -> Option<i64> {
        if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let (y, m, d) = if t.contains('-') {
        let f: Vec<&str> = t.split('-').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[0], 4)?, num(f[1], 2)?, num(f[2], 2)?)
    } else if t.contains('/') {
        let f: Vec<&str> = t.split('/').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[2], 4)?, num(f[0], 2)?, num(f[1], 2)?)
    } else {
        return None;
    };
    if !(1990..=2100).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if d < 1 || d > dim {
        return None;
    }
    Some(days_from_civil(y, m as u32, d as u32))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverAge {
    pub device_id: String,
    pub driver: Option<String>,
    pub age_days: i64,
    pub stale: bool,
}

/// Drivers older than `stale_after_days` relative to `today_epoch_days`.
/// Only devices carrying a parseable Driver date property are judged;
/// absence of a date is reported nowhere rather than guessed.
pub fn stale_drivers(
    devices: &[Device],
    today_epoch_days: i64,
    stale_after_days: i64,
) -> Vec<DriverAge> {
    let mut out: Vec<DriverAge> = devices
        .iter()
        .filter_map(|d| {
            let date = d
                .property("Driver date")
                .or_else(|| d.property("driver_date"))?;
            let days = parse_driver_date(date)?;
            let age = today_epoch_days.saturating_sub(days);
            Some(DriverAge {
                device_id: d.id.clone(),
                driver: d.driver.clone(),
                age_days: age,
                // A negative threshold is a broken policy, not
                // "everything is stale": nothing is judged stale.
                stale: stale_after_days >= 0 && age > stale_after_days,
            })
        })
        .filter(|a| a.stale)
        .collect();
    out.sort_by(|a, b| {
        b.age_days
            .cmp(&a.age_days)
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    out
}

// ---------- Windows problem codes (CM_PROB_*) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProblemCode {
    pub code: u32,
    pub title: &'static str,
    /// Plan-only remediation steps, safest first.
    pub steps: &'static [&'static str],
    /// True when a step removes/uninstalls or edits the registry and
    /// therefore needs explicit confirmation before anyone runs it.
    pub confirmation_required: bool,
}

/// Catalog subset of Windows Configuration Manager problem codes
/// with honest, plan-only remediation. Unknown codes return `None`
/// rather than an invented explanation.
pub fn problem_code(code: u32) -> Option<ProblemCode> {
    let (title, steps, confirm): (&str, &[&str], bool) = match code {
        1 => (
            "Device is not configured correctly",
            &[
                "Check for a driver update from the manufacturer",
                "Reinstall the driver",
            ],
            true,
        ),
        3 => (
            "Driver may be corrupted or system low on memory/resources",
            &[
                "Close memory-heavy programs and retry",
                "Reinstall the driver",
            ],
            true,
        ),
        10 => (
            "Device cannot start",
            &[
                "Check the device is seated/powered",
                "Update or reinstall the driver",
                "Check Event Viewer for the start failure detail",
            ],
            true,
        ),
        12 => (
            "Not enough free resources (IRQ/IO/memory conflict)",
            &[
                "Identify the conflicting device in resource lists",
                "Disable an unused conflicting device",
                "Update BIOS/firmware",
            ],
            true,
        ),
        14 => (
            "Device needs a restart to work properly",
            &["Restart the computer"],
            false,
        ),
        18 => (
            "Drivers need to be reinstalled",
            &["Reinstall the driver from the manufacturer package"],
            true,
        ),
        19 => (
            "Registry configuration is incomplete or damaged",
            &[
                "Uninstall the device, then scan for hardware changes",
                "Restore from a system restore point if that fails",
            ],
            true,
        ),
        21 => (
            "Windows is removing the device",
            &["Wait for removal to finish, then restart if it persists"],
            false,
        ),
        22 => ("Device is disabled", &["Enable the device"], false),
        24 => (
            "Device is not present, not working, or lacks drivers",
            &[
                "Reconnect the device",
                "Install the driver",
                "Remove the ghost entry if the device is gone for good",
            ],
            true,
        ),
        28 => (
            "Drivers are not installed",
            &["Install the driver from the manufacturer or Windows Update"],
            false,
        ),
        29 => (
            "Firmware did not provide required resources",
            &[
                "Enable the device in BIOS/UEFI setup",
                "Update BIOS/firmware",
            ],
            false,
        ),
        31 => (
            "Device is not working properly (driver could not load)",
            &["Update or reinstall the driver", "Check dependent services"],
            true,
        ),
        32 => (
            "Driver (service) is disabled",
            &["Set the driver service start type back to its default"],
            true,
        ),
        37 => (
            "Driver could not be initialised",
            &["Reinstall the driver", "Check for a newer driver version"],
            true,
        ),
        38 => (
            "Previous driver instance still in memory",
            &["Restart the computer"],
            false,
        ),
        39 => (
            "Driver could not be loaded (corrupt or missing file)",
            &["Reinstall the driver", "Run system file check"],
            true,
        ),
        40 => (
            "Registry service information is missing or invalid",
            &["Reinstall the driver"],
            true,
        ),
        41 => (
            "Driver loaded but hardware device not found",
            &[
                "Reconnect/reseat the device",
                "Remove the ghost entry and rescan",
            ],
            true,
        ),
        42 => (
            "Duplicate device detected",
            &[
                "Remove the duplicate/ghost entry, then rescan",
                "Restart the computer",
            ],
            true,
        ),
        43 => (
            "Device stopped because it reported problems",
            &[
                "Check Event Viewer for the device error",
                "Update or reinstall the driver",
                "Test the hardware on another port/machine",
            ],
            true,
        ),
        44 => (
            "Application or service shut the device down",
            &["Restart the computer", "Update the driver"],
            false,
        ),
        45 => (
            "Device is not connected",
            &[
                "Reconnect the device",
                "Remove the entry if it is gone for good",
            ],
            true,
        ),
        47 => (
            "Device prepared for safe removal but not removed",
            &["Unplug the device, or restart to bring it back"],
            false,
        ),
        48 => (
            "Driver blocked from starting (known incompatibility)",
            &["Install a newer, compatible driver version"],
            false,
        ),
        49 => (
            "System hive too large; new devices cannot start",
            &["Remove unused/ghost device entries", "Restart the computer"],
            true,
        ),
        52 => (
            "Driver digital signature cannot be verified",
            &[
                "Install a signed driver from the manufacturer",
                "Do not disable signature enforcement permanently",
            ],
            false,
        ),
        _ => return None,
    };
    Some(ProblemCode {
        code,
        title,
        steps,
        confirmation_required: confirm,
    })
}

/// Devices whose properties carry a Windows problem code, with the
/// catalog entry when known.
pub fn problem_code_devices(devices: &[Device]) -> Vec<(String, u32, Option<ProblemCode>)> {
    let mut out: Vec<(String, u32, Option<ProblemCode>)> = devices
        .iter()
        .filter_map(|d| {
            // One canonical parser: the loose trim+parse here used
            // to accept signed/zero-padded codes the strict
            // reported_problem_code refuses, and reject its
            // "Code 28"/hex spellings.
            let code = crate::problem::reported_problem_code(d)?;
            (code != 0).then(|| (d.id.clone(), code, problem_code(code)))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

// ---------- export ----------

fn csv_cell(s: &str) -> String {
    // Same guard as bundle::csv_field (proof143): importers trim
    // leading whitespace (incl. NBSP) and strip format chars before
    // deciding a cell is a formula, so look past both; `|` starts a
    // formula in some importers too.
    let probe: String = s
        .chars()
        .filter(|c| crate::sanitize_untrusted(&c.to_string(), 1) == c.to_string())
        .collect();
    let guarded = if probe.trim_start().starts_with(['=', '+', '-', '@', '|']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r'])
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // DEL, line/paragraph separators and format/bidi chars
            // are escaped too (proof143): raw, they spoof the
            // identity a JSON reader displays.
            c if (c as u32) < 0x20
                || c == '\u{7f}'
                || crate::sanitize_untrusted(&c.to_string(), 1).is_empty() =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

pub fn export_inventory_csv(devices: &[Device]) -> String {
    let mut out = String::from("id,name,category,status,manufacturer,driver,bus,location\n");
    for d in devices.iter().take(100_000) {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            csv_cell(&d.id),
            csv_cell(&d.name),
            csv_cell(d.category.label()),
            csv_cell(d.status.label()),
            csv_cell(d.manufacturer.as_deref().unwrap_or("")),
            csv_cell(d.driver.as_deref().unwrap_or("")),
            csv_cell(&d.bus),
            csv_cell(&d.location)
        ));
    }
    out
}

pub fn export_inventory_json(devices: &[Device]) -> String {
    let mut out = String::from("[\n");
    let capped: Vec<&Device> = devices.iter().take(100_000).collect();
    for (i, d) in capped.iter().enumerate() {
        out.push_str(&format!(
            "  {{\"id\": \"{}\", \"name\": \"{}\", \"category\": \"{}\", \"status\": \"{}\", \"manufacturer\": {}, \"driver\": {}, \"bus\": \"{}\"}}{}\n",
            json_escape(&d.id),
            json_escape(&d.name),
            json_escape(d.category.label()),
            json_escape(d.status.label()),
            d.manufacturer
                .as_ref()
                .map(|m| format!("\"{}\"", json_escape(m)))
                .unwrap_or_else(|| "null".into()),
            d.driver
                .as_ref()
                .map(|m| format!("\"{}\"", json_escape(m)))
                .unwrap_or_else(|| "null".into()),
            json_escape(&d.bus),
            if i + 1 == capped.len() { "" } else { "," }
        ));
    }
    out.push_str("]\n");
    out
}

/// Count devices by status, for an inventory header line.
pub fn status_counts(devices: &[Device]) -> [(Status, usize); 4] {
    let mut counts = [
        (Status::Working, 0),
        (Status::NoDriver, 0),
        (Status::Disabled, 0),
        (Status::Unknown, 0),
    ];
    for d in devices {
        for (status, n) in counts.iter_mut() {
            if *status == d.status {
                *n += 1;
            }
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    fn dev(id: &str, name: &str, driver: Option<&str>, status: Status) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: Some(format!("/sys/{id}")),
            properties: Vec::new(),
        }
    }

    #[test]
    fn diff_added_removed_changed() {
        let before = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            dev("pci:2", "Old Wi-Fi", Some("iwlwifi"), Status::Working),
            dev("pci:3", "GPU", Some("i915"), Status::Working),
        ];
        let mut gpu = dev("pci:3", "GPU", Some("xe"), Status::Working);
        gpu.properties = vec![("Driver version".into(), "2.0".into())];
        let after = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            gpu,
            dev("usb:1", "Webcam", None, Status::NoDriver),
        ];
        let diff = diff_inventories(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("i915 -> xe")));
        assert!(diff_inventories(&before, &before).is_empty());
    }

    #[test]
    fn duplicates_by_id_path_and_name() {
        let mut a = dev("pci:1", "NIC", None, Status::Working);
        let b = dev("pci:1", "NIC", None, Status::Working);
        let mut c = dev("pci:2", "NIC", None, Status::Working);
        c.sysfs_path = a.sysfs_path.clone();
        a.sysfs_path = Some("/sys/shared".into());
        c.sysfs_path = Some("/sys/shared".into());
        let groups = find_duplicates(&[a, b, c]);
        assert!(groups.iter().any(|g| g.reason.contains("enumerated")));
        assert!(groups.iter().any(|g| g.reason.contains("sysfs path")));
        assert!(groups.iter().any(|g| g.reason.contains("named")));
        // Same name, different bus: not a duplicate.
        let mut usb = dev("usb:9", "NIC", None, Status::Working);
        usb.bus = "usb".into();
        usb.sysfs_path = Some("/sys/usb9".into());
        let pci = dev("pci:9", "NIC", None, Status::Working);
        assert!(find_duplicates(&[usb, pci]).is_empty());
    }

    #[test]
    fn driver_versions_and_dates() {
        assert_eq!(
            compare_driver_versions("31.0.101.5590", "31.0.101.4502"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2", "1.2.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(compare_driver_versions("2.0", "10.0"), Some(Ordering::Less));
        assert_eq!(compare_driver_versions("", "1.0"), None);

        let today = parse_driver_date("2026-12-18").unwrap();
        assert_eq!(parse_driver_date("12/18/2026"), Some(today));
        assert_eq!(parse_driver_date("2026-13-01"), None);
        let mut old = dev("pci:1", "NIC", Some("e1000e"), Status::Working);
        old.properties = vec![("Driver date".into(), "2020-01-01".into())];
        let mut fresh = dev("pci:2", "GPU", Some("xe"), Status::Working);
        fresh.properties = vec![("Driver date".into(), "2026-12-01".into())];
        let stale = stale_drivers(&[old, fresh], today, 730);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].device_id, "pci:1");
        assert!(stale[0].age_days > 2000);
    }

    #[test]
    fn problem_codes_catalog() {
        let c43 = problem_code(43).unwrap();
        assert!(c43.title.contains("stopped"));
        assert!(c43.confirmation_required);
        assert!(!problem_code(22).unwrap().confirmation_required);
        assert!(problem_code(999).is_none());
        assert!(problem_code(0).is_none());

        let mut d = dev("pci:1", "NIC", None, Status::Unknown);
        d.properties = vec![("Problem code".into(), "43".into())];
        let found = problem_code_devices(&[d]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, 43);
        assert!(found[0].2.is_some());
    }

    #[test]
    fn proof116_problem_code_devices_canonical_parity() {
        // Same spellings reported_problem_code accepts/refuses; a
        // signed or zero-padded code is a different writer.
        for (raw, want) in [
            ("43", Some(43)),
            ("Code 28", Some(28)),
            ("0x1c", Some(28)),
            ("+43", None),
            ("043", None),
            ("43 ", Some(43)),
            ("0", None),
        ] {
            let mut d = dev("pci:1", "NIC", None, Status::Unknown);
            d.properties = vec![("Problem code".into(), raw.into())];
            let found = problem_code_devices(&[d]);
            assert_eq!(found.first().map(|f| f.1), want, "{raw:?}");
        }
    }

    #[test]
    fn export_escapes_and_guards() {
        let mut d = dev(
            "pci:1",
            "=HYPERLINK(\"x\")",
            Some("drv,\"q\""),
            Status::Working,
        );
        d.manufacturer = None;
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(csv.contains("'=HYPERLINK"), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(json.contains("\\\"x\\\""), "{json}");
        assert!(json.contains("\"manufacturer\": null"));
        assert_eq!(
            status_counts(&[dev("a", "A", None, Status::Working)])[0].1,
            1
        );
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    use std::cmp::Ordering;
    #[test]
    fn proof55_version_compare_strict() {
        assert_eq!(compare_driver_versions("abc", "1.0"), None);
        assert_eq!(compare_driver_versions("1..2", "1.2"), None);
        assert_eq!(compare_driver_versions("01", "1"), Some(Ordering::Equal));
        assert_eq!(
            compare_driver_versions("99999999999999999999999", "1"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2.3.4.5.6.7.8.9", "1.2.3.4.5.6.7.8.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_driver_versions("v1.2", "1.2"), None);
    }
    #[test]
    fn proof55_driver_date_calendar_strict() {
        for bad in [
            "2026-02-31",
            "2026-04-31",
            "2023-02-29",
            "+2026-01-01",
            "2026-1-1",
            "01/32/2026",
            "2/30/2026",
        ] {
            assert_eq!(parse_driver_date(bad), None, "{bad}");
        }
        assert!(parse_driver_date("2024-02-29").is_some());
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    #[test]
    fn proof72_version_shape_and_stale_threshold() {
        assert_eq!(compare_driver_versions("1-2", "1.2"), None);
        assert_eq!(compare_driver_versions("1_2", "1.2"), None);
        assert_eq!(compare_driver_versions(" 1.2", "1.2"), None);
        assert_eq!(compare_driver_versions("1.2 ", "1.2"), None);
        assert_eq!(parse_driver_date(" 2026-01-01"), None);
        let today = parse_driver_date("2026-12-18").unwrap();
        let mut fresh = dev72("pci:2", "2026-12-01");
        assert!(stale_drivers(&[fresh.clone()], today, -1).is_empty());
        fresh.properties = vec![("Driver date".into(), "2027-01-01".into())];
        assert!(stale_drivers(&[fresh], today, -100).is_empty());
    }
    fn dev72(id: &str, date: &str) -> Device {
        let mut d = crate::Device {
            id: id.into(),
            name: "GPU".into(),
            category: Category::Display,
            status: Status::Working,
            manufacturer: None,
            driver: Some("xe".into()),
            location: String::new(),
            bus: "pci".into(),
            sysfs_path: None,
            properties: vec![("Driver date".into(), date.into())],
        };
        d.properties[0].1 = date.into();
        d
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    fn dev(name: &str) -> Device {
        Device {
            id: "pci:1".into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("e1000e".into()),
            bus: "pci".into(),
            location: "PCI 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn proof143_inventory_export_formula_and_json_spoof_guards() {
        for name in [
            " =cmd",
            "\t=cmd",
            "\u{a0}=cmd",
            "\u{200b}=cmd",
            "|cmd",
            "a\rb",
            " pad ",
        ] {
            let csv = export_inventory_csv(&[dev(name)]);
            let row = csv.lines().nth(1).unwrap();
            assert!(
                row.contains(&format!("'{name}"))
                    || row.contains(&format!("\"'{name}\""))
                    || row.contains("\"a\rb\"")
                    || row.contains("\" pad \""),
                "{name:?} -> {row:?}"
            );
            assert!(
                !row.contains(", =cmd") && !row.contains(",\t=cmd"),
                "{row:?}"
            );
        }
        let json = export_inventory_json(&[dev("a\u{202e}b\u{2028}c\u{7f}d")]);
        assert!(
            json.contains("\\u202e") && json.contains("\\u2028") && json.contains("\\u007f"),
            "{json}"
        );
        assert!(!json.contains('\u{202e}'));
    }
}
