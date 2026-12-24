//! Device diagnosis: turn raw enumeration facts into an honest,
//! evidence-backed health verdict plus next steps.
//!
//! Honesty rules: a bound driver is reported as "working", never as
//! "driver up to date" (Crabby has no driver-store integration on any
//! platform, so it cannot know whether a newer driver exists).
//! Devices that legitimately have no driver (CPUs, firmware) are not
//! flagged as problems. Every verdict carries the evidence rows it
//! was derived from so the UI/agent can show its work.

use crate::{Category, Device, Status};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Info,
    Warning,
    Problem,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Info => "Info",
            Severity::Warning => "Attention",
            Severity::Problem => "Problem",
        }
    }
}

/// What "update driver" can honestly promise for this device today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverUpdateState {
    /// No driver-store integration exists; Crabby cannot check for,
    /// download, or install a newer driver.
    NotAvailable,
    /// This device class does not use a loadable driver.
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverUpdatePlan {
    pub state: DriverUpdateState,
    pub summary: String,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnosis {
    pub severity: Severity,
    pub headline: String,
    pub detail: String,
    /// Facts the verdict rests on, e.g. "driver: nvme", "status: …".
    pub evidence: Vec<String>,
    pub next_steps: Vec<String>,
    pub driver_update: DriverUpdatePlan,
}

/// Categories whose devices normally have no loadable driver bound;
/// `driver: None` there is expected, not a fault.
fn driver_not_applicable(d: &Device) -> bool {
    matches!(d.category, Category::Processors | Category::Firmware)
        || d.bus == "cpu"
        || d.bus == "dmi"
}

/// A driver/manufacturer field is identity evidence only when it is
/// exact, non-blank text: empty, padded, or format-spoofed values
/// (proof143) are absence, never proof a driver is bound.
fn clean_field(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| {
        !s.is_empty() && s.trim() == *s && crate::sanitize_untrusted(s, s.chars().count()) == *s
    })
}

fn driver_plan(d: &Device) -> DriverUpdatePlan {
    if driver_not_applicable(d) {
        return DriverUpdatePlan {
            state: DriverUpdateState::NotApplicable,
            summary: "No loadable driver applies to this device.".into(),
            steps: vec![
                "Firmware/CPU updates come from the system vendor, not a driver store.".into(),
            ],
        };
    }
    let mut steps = vec![
        "Crabby has no driver-store integration yet, so it cannot check for or install a newer driver.".into(),
    ];
    match clean_field(&d.driver) {
        Some(driver) => steps.push(format!(
            "Currently bound driver: {driver}. Whether a newer one exists is unknown to Crabby."
        )),
        None => steps.push(
            "No driver is bound. Check the vendor/OS package source for this hardware ID.".into(),
        ),
    }
    if let Some(mfr) = clean_field(&d.manufacturer) {
        steps.push(format!("Vendor of record: {mfr}."));
    }
    DriverUpdatePlan {
        state: DriverUpdateState::NotAvailable,
        summary: "Driver update unavailable: no driver store.".into(),
        steps,
    }
}

pub fn diagnose(d: &Device) -> Diagnosis {
    let mut evidence = vec![
        format!("status: {}", d.status.label()),
        format!("bus: {}", d.bus),
        format!("location: {}", d.location),
    ];
    evidence.push(match clean_field(&d.driver) {
        Some(driver) => format!("driver: {driver}"),
        None => "driver: none bound".into(),
    });
    if let Some(mfr) = clean_field(&d.manufacturer) {
        evidence.push(format!("manufacturer: {mfr}"));
    }
    let plan = driver_plan(d);
    let (severity, headline, detail, next_steps): (Severity, String, String, Vec<String>) =
        match d.status {
            Status::Working if driver_not_applicable(d) => (
                Severity::Ok,
                "Working; no driver needed".into(),
                "This device class runs without a loadable driver, so the empty driver field is expected.".into(),
                vec!["No action needed.".into()],
            ),
            Status::Working => (
                Severity::Ok,
                "Working properly".into(),
                match clean_field(&d.driver) {
                    Some(driver) => format!(
                        "Driver {driver} is bound. Crabby cannot tell whether a newer driver exists."
                    ),
                    None => "Present and usable; no bound driver was reported by enumeration."
                        .into(),
                },
                vec!["No action needed.".into()],
            ),
            Status::NoDriver => (
                Severity::Problem,
                "No driver bound".into(),
                "The hardware is present but nothing is driving it, so it is not usable until a driver binds.".into(),
                vec![
                    "Scan for hardware changes to retry binding.".into(),
                    "Install the vendor/OS driver package for this hardware, then rescan.".into(),
                    "Crabby cannot download or install drivers yet.".into(),
                ],
            ),
            Status::Disabled => (
                Severity::Warning,
                "Device is disabled".into(),
                "The device is present but switched off; it will not function until enabled."
                    .into(),
                vec![
                    "Enable the device if you need it.".into(),
                    "If it was disabled deliberately, no action is needed.".into(),
                ],
            ),
            Status::Unknown => (
                Severity::Warning,
                "State could not be determined".into(),
                "Enumeration found the device but could not confirm whether it works. This is not proof of a fault.".into(),
                vec![
                    "Refresh / scan for hardware changes and check again.".into(),
                    "If it persists, inspect the device properties for missing fields.".into(),
                ],
            ),
        };
    // A working device with no manufacturer of record is only an
    // informational gap; never upgrade it to a problem.
    let severity = if severity == Severity::Ok
        && !driver_not_applicable(d)
        && (clean_field(&d.manufacturer).is_none() || clean_field(&d.driver).is_none())
    {
        Severity::Info
    } else {
        severity
    };
    Diagnosis {
        severity,
        headline,
        detail,
        evidence,
        next_steps,
        driver_update: plan,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthSummary {
    /// Unix seconds when this summary was computed (0 = unknown).
    pub captured_at: i64,
    pub total: usize,
    pub ok: usize,
    pub info: usize,
    pub warning: usize,
    pub problem: usize,
    /// Ids needing attention, problems first, then warnings.
    pub attention_ids: Vec<String>,
}

impl HealthSummary {
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        crate::freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn headline(&self) -> String {
        if self.total == 0 {
            return "No devices enumerated".into();
        }
        if self.problem > 0 {
            return format!("{} device(s) need a driver or repair", self.problem);
        }
        if self.warning > 0 {
            return format!("{} device(s) need attention", self.warning);
        }
        "All enumerated devices are working".into()
    }
}

pub fn health_summary(devices: &[Device]) -> HealthSummary {
    let mut s = HealthSummary {
        captured_at: crate::now_unix_secs(),
        total: devices.len(),
        ..Default::default()
    };
    let mut attention: Vec<(Severity, String)> = Vec::new();
    for d in devices {
        match diagnose(d).severity {
            Severity::Ok => s.ok += 1,
            Severity::Info => s.info += 1,
            Severity::Warning => {
                s.warning += 1;
                attention.push((Severity::Warning, d.id.clone()));
            }
            Severity::Problem => {
                s.problem += 1;
                attention.push((Severity::Problem, d.id.clone()));
            }
        }
    }
    // Problems first; stable within a severity (enumeration order).
    attention.sort_by(|a, b| b.0.cmp(&a.0));
    s.attention_ids = attention.into_iter().map(|(_, id)| id).collect();
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(status: Status, category: Category, driver: Option<&str>) -> Device {
        Device {
            id: "pci:0000:00:03.0".into(),
            name: "Test device".into(),
            category,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI bus 0, device 3, function 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn working_never_claims_driver_is_current() {
        let d = diagnose(&dev(Status::Working, Category::Network, Some("e1000e")));
        assert_eq!(d.severity, Severity::Ok);
        assert!(d.detail.contains("cannot tell whether a newer driver"));
        assert_eq!(d.driver_update.state, DriverUpdateState::NotAvailable);
        assert!(d.evidence.iter().any(|e| e == "driver: e1000e"));
    }

    #[test]
    fn cpu_without_driver_is_not_a_problem() {
        let mut cpu = dev(Status::Working, Category::Processors, None);
        cpu.bus = "cpu".into();
        let d = diagnose(&cpu);
        assert_eq!(d.severity, Severity::Ok);
        assert_eq!(d.driver_update.state, DriverUpdateState::NotApplicable);
    }

    #[test]
    fn no_driver_is_problem_with_honest_steps() {
        let d = diagnose(&dev(Status::NoDriver, Category::Display, None));
        assert_eq!(d.severity, Severity::Problem);
        assert!(d.next_steps.iter().any(|s| s.contains("cannot download")));
    }

    #[test]
    fn disabled_and_unknown_are_warnings_not_problems() {
        assert_eq!(
            diagnose(&dev(Status::Disabled, Category::Usb, Some("usbhid"))).severity,
            Severity::Warning
        );
        let u = diagnose(&dev(Status::Unknown, Category::Other, None));
        assert_eq!(u.severity, Severity::Warning);
        assert!(u.detail.contains("not proof of a fault"));
    }

    #[test]
    fn missing_manufacturer_is_info_only() {
        let mut d = dev(Status::Working, Category::Storage, Some("nvme"));
        d.manufacturer = None;
        assert_eq!(diagnose(&d).severity, Severity::Info);
    }

    #[test]
    fn health_summary_counts_and_orders_attention() {
        let devices = vec![
            dev(Status::Working, Category::Network, Some("e1000e")),
            dev(Status::Disabled, Category::Usb, Some("usbhid")),
            dev(Status::NoDriver, Category::Display, None),
        ];
        let s = health_summary(&devices);
        assert_eq!((s.total, s.ok, s.warning, s.problem), (3, 1, 1, 1));
        assert_eq!(s.attention_ids.len(), 2);
        // Problem (display, same id in fixture order last) listed first.
        assert!(s.headline().contains("need a driver"));
        assert_eq!(health_summary(&[]).headline(), "No devices enumerated");
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    fn dev(driver: Option<&str>, mfr: Option<&str>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "GPU".into(),
            category: Category::Display,
            status: Status::Working,
            manufacturer: mfr.map(str::to_string),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn proof143_blank_or_spoofed_driver_manufacturer_not_working_proof() {
        for driver in ["", " ", "\u{200b}", "xe\u{202e}", " xe "] {
            let d = diagnose(&dev(Some(driver), Some("Acme")));
            assert_ne!(d.severity, Severity::Ok, "driver {driver:?}");
            assert!(!d.detail.contains("is bound"), "{driver:?}: {}", d.detail);
        }
        for mfr in ["", " ", "\u{feff}"] {
            assert_eq!(
                diagnose(&dev(Some("xe"), Some(mfr))).severity,
                Severity::Info,
                "mfr {mfr:?}"
            );
        }
        assert_eq!(
            diagnose(&dev(Some("xe"), Some("Acme"))).severity,
            Severity::Ok
        );
    }
}
