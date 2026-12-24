//! Driver registry model: bus/device/driver matching with
//! deny-by-default capabilities.
//!
//! This is the *design, expressed as testable code*, not a working
//! driver subsystem: no hardware is probed here, no interrupts are
//! routed, no DMA is mapped. What it pins down, so later hardware
//! work does not re-litigate it:
//!
//! * Drivers declare what they match (PCI ID/class rules, or a
//!   platform/ACPI name) and what capabilities they require.
//! * Devices are registered by bus enumeration (PCI, ACPI, platform).
//! * Binding picks the highest-scoring matching driver, and only if
//!   policy grants every capability the driver requires. Denied
//!   bindings are recorded as denied, never silently bound.
//!   (Same deny-by-default posture as the agent semantic API.)
//! * Fixed-capacity tables, no allocation: early boot registers the
//!   console/serial drivers before a heap exists.
//!
//! The full design rationale, per-driver roadmap, and honest
//! difficulty assessment live in `../../docs/DRIVERS.md`.

use crate::pci::{MatchRule, PciAddress, PciId};

/// Capabilities a driver may require. Granted by policy, never
/// assumed: a driver that asks for DMA on a system whose IOMMU is
/// not yet configured gets denied, not a free pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities(pub u32);

impl Capabilities {
    pub const NONE: Self = Capabilities(0);
    /// Memory-mapped register access (BARs).
    pub const MMIO: Self = Capabilities(1 << 0);
    /// Legacy port I/O (x86 in/out).
    pub const PORT_IO: Self = Capabilities(1 << 1);
    /// Interrupt delivery (MSI/MSI-X or IOAPIC line).
    pub const IRQ: Self = Capabilities(1 << 2);
    /// DMA into system memory (requires IOMMU domain; see DRIVERS.md).
    pub const DMA: Self = Capabilities(1 << 3);
    /// Firmware interaction (ACPI AML, UEFI runtime, SMM-adjacent).
    pub const FIRMWARE: Self = Capabilities(1 << 4);
    /// Can keep the machine awake / veto suspend (power management).
    pub const POWER: Self = Capabilities(1 << 5);

    pub const fn union(self, other: Self) -> Self {
        Capabilities(self.0 | other.0)
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    /// Bits outside the defined set are not grantable: a driver
    /// requiring an invented bit must not bind just because
    /// policy happened to grant the same invented bit.
    pub const fn is_known(self) -> bool {
        self.0 & !0b11_1111 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    Pci,
    /// ACPI-enumerated devices (identified by _HID/_CID string).
    Acpi,
    /// Fixed platform devices known by construction (COM1 serial,
    /// GOP framebuffer, PS/2 controller).
    Platform,
}

/// Implementation stage of a driver, for honest status reporting.
/// A driver registered as `DesignOnly` participates in matching
/// tests but must never be reported as working hardware support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverStage {
    /// Exists only as a descriptor + design doc entry.
    DesignOnly,
    /// Probes/identifies hardware, does not operate it.
    ProbeOnly,
    /// Operates hardware in the prototype (QEMU-verified at most).
    Prototype,
}

#[derive(Debug, Clone, Copy)]
pub struct DriverDescriptor {
    pub name: &'static str,
    pub bus: Bus,
    /// PCI match rules (empty for non-PCI buses).
    pub pci_rules: &'static [MatchRule],
    /// ACPI _HID or platform name (empty for PCI).
    pub named_id: &'static str,
    pub requires: Capabilities,
    pub stage: DriverStage,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceDescriptor {
    pub bus: Bus,
    /// PCI identity when `bus == Bus::Pci`.
    pub pci_id: Option<PciId>,
    /// PCI address when `bus == Bus::Pci` (from enumeration).
    pub pci_address: Option<PciAddress>,
    /// ACPI _HID or platform name otherwise.
    pub named_id: &'static str,
    /// Human label for logs, e.g. "0000:00:1f.2".
    pub label: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingState {
    /// Bound, with the driver's stage carried in the result so
    /// a probe-only driver can never be counted as operating
    /// hardware by a caller that only looks at the variant.
    Bound {
        driver: usize,
        score: u32,
        stage: DriverStage,
    },
    /// Two or more bindable drivers tie at the top score:
    /// registration order must not silently pick the winner.
    Ambiguous { score: u32 },
    /// A driver matched but policy denied its capabilities.
    Denied {
        driver: usize,
        missing: Capabilities,
    },
    /// No driver matched.
    Unmatched,
    /// Best match is design-only: it must never be reported as
    /// bound/working hardware support, whatever policy grants.
    DesignOnly { driver: usize, score: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    Full,
    DuplicateDriver(&'static str),
    /// Same PCI address / named device registered twice.
    DuplicateDevice,
    /// Descriptor fields contradict each other or the bus model
    /// (empty name, unknown capability bits, PCI driver with no
    /// rules, PCI device with no id/address, ...).
    InvalidDescriptor,
}

pub struct Registry<const MAX_DRIVERS: usize, const MAX_DEVICES: usize> {
    drivers: [Option<DriverDescriptor>; MAX_DRIVERS],
    devices: [Option<DeviceDescriptor>; MAX_DEVICES],
    driver_count: usize,
    device_count: usize,
}

/// Descriptor strings end up in boot logs: bounded length and
/// printable ASCII only, so a forged descriptor cannot inject
/// fake log lines or make registration scan unbounded text.
fn string_ok(s: &str) -> bool {
    // Printable ASCII, bounded, and no leading/trailing space:
    // "COM1 " and "   " are not identities, they are near-miss
    // duplicates waiting to shadow the real name in logs.
    s.len() <= 64
        && s.bytes().all(|b| (0x20..0x7F).contains(&b))
        && !s.starts_with(' ')
        && !s.ends_with(' ')
}

/// A name that must identify something: non-empty after the
/// string hygiene above.
fn name_ok(s: &str) -> bool {
    !s.is_empty() && string_ok(s)
}

impl<const MAX_DRIVERS: usize, const MAX_DEVICES: usize> Registry<MAX_DRIVERS, MAX_DEVICES> {
    pub const fn new() -> Self {
        Registry {
            drivers: [None; MAX_DRIVERS],
            devices: [None; MAX_DEVICES],
            driver_count: 0,
            device_count: 0,
        }
    }

    pub fn register_driver(&mut self, d: DriverDescriptor) -> Result<usize, RegistryError> {
        let bus_shape_ok = match d.bus {
            // Bounded rule count: bind() scans every rule, so an
            // unbounded static slice is unbounded work per bind.
            Bus::Pci => {
                !d.pci_rules.is_empty()
                    && d.pci_rules.len() <= 64
                    && d.named_id.is_empty()
                    && d.pci_rules.iter().enumerate().all(|(i, r)| {
                        // Not the match-everything wildcard, not a
                        // dead rule (vendor 0 is an absent device),
                        // not device-only (device ids are not
                        // unique across vendors), no duplicates.
                        r.is_valid() && !d.pci_rules[..i].contains(r)
                    })
            }
            Bus::Acpi | Bus::Platform => d.pci_rules.is_empty() && name_ok(d.named_id),
        };
        if !name_ok(d.name) || !string_ok(d.named_id) || !d.requires.is_known() || !bus_shape_ok {
            return Err(RegistryError::InvalidDescriptor);
        }
        if self
            .drivers
            .iter()
            .flatten()
            .any(|existing| existing.name.eq_ignore_ascii_case(d.name))
        {
            return Err(RegistryError::DuplicateDriver(d.name));
        }
        // Two drivers for one named (ACPI/platform) device is
        // first-wins tie shadowing; PCI overlap stays legal
        // because scores disambiguate it.
        if d.bus != Bus::Pci
            && self.drivers.iter().flatten().any(|existing| {
                existing.named_id.eq_ignore_ascii_case(d.named_id) && !existing.named_id.is_empty()
            })
        {
            return Err(RegistryError::InvalidDescriptor);
        }
        if self.driver_count >= MAX_DRIVERS {
            return Err(RegistryError::Full);
        }
        let idx = self.driver_count;
        self.drivers[idx] = Some(d);
        self.driver_count += 1;
        Ok(idx)
    }

    pub fn register_device(&mut self, d: DeviceDescriptor) -> Result<usize, RegistryError> {
        let bus_shape_ok = match d.bus {
            Bus::Pci => {
                d.named_id.is_empty()
                    && matches!(d.pci_id, Some(id) if id.vendor != 0 && id.vendor != 0xFFFF && id.device != 0xFFFF)
                    && matches!(d.pci_address, Some(a) if a.device < 32 && a.function < 8)
            }
            Bus::Acpi | Bus::Platform => {
                d.pci_id.is_none() && d.pci_address.is_none() && name_ok(d.named_id)
            }
        };
        if !bus_shape_ok || !string_ok(d.named_id) || !name_ok(d.label) {
            return Err(RegistryError::InvalidDescriptor);
        }
        // One registration per physical device: a duplicate would
        // double-bind/double-probe the same hardware.
        if self.devices.iter().flatten().any(|existing| {
            // Named devices are one physical device whatever bus
            // label they arrived under (ACPI "COM1" and platform
            // "COM1" must not double-register).
            (!d.named_id.is_empty() && existing.named_id.eq_ignore_ascii_case(d.named_id))
                // Labels are the log identity: one label, one
                // physical device, whatever the bus.
                || existing.label.eq_ignore_ascii_case(d.label)
                || (existing.bus == d.bus
                    && d.bus == Bus::Pci
                    && existing.pci_address == d.pci_address)
        }) {
            return Err(RegistryError::DuplicateDevice);
        }
        if self.device_count >= MAX_DEVICES {
            return Err(RegistryError::Full);
        }
        let idx = self.device_count;
        self.devices[idx] = Some(d);
        self.device_count += 1;
        Ok(idx)
    }

    pub fn driver_count(&self) -> usize {
        self.driver_count
    }
    pub fn device_count(&self) -> usize {
        self.device_count
    }
    pub fn driver(&self, idx: usize) -> Option<&DriverDescriptor> {
        self.drivers.get(idx).and_then(|d| d.as_ref())
    }

    fn match_score(driver: &DriverDescriptor, device: &DeviceDescriptor) -> Option<u32> {
        if driver.bus != device.bus {
            return None;
        }
        match device.bus {
            Bus::Pci => {
                let id = device.pci_id?;
                driver.pci_rules.iter().filter_map(|r| r.score(&id)).max()
            }
            Bus::Acpi | Bus::Platform => {
                // ACPI _HID / platform names are case-insensitive
                // identities (registration rejects case variants
                // as duplicates, so this cannot be ambiguous).
                if !driver.named_id.is_empty()
                    && driver.named_id.eq_ignore_ascii_case(device.named_id)
                {
                    Some(50)
                } else {
                    None
                }
            }
        }
    }

    /// Decide the binding for one device under a capability policy.
    /// `granted` is the set of capabilities policy allows *any*
    /// driver to hold right now (e.g. DMA withheld until the IOMMU
    /// is configured). The highest-scoring *bindable* driver wins;
    /// design-only/denied is reported only when nothing can bind.
    pub fn bind(&self, device_idx: usize, granted: Capabilities) -> BindingState {
        let device = match self.devices.get(device_idx).and_then(|d| d.as_ref()) {
            Some(d) => d,
            None => return BindingState::Unmatched,
        };
        // Unknown granted bits are not grantable (mirror of the
        // requires-side check): policy inventing a bit must not
        // satisfy a driver requiring that same invented bit.
        let granted = Capabilities(granted.0 & 0b11_1111);
        let mut best: Option<(usize, u32)> = None;
        let mut best_tie = false;
        let mut best_bindable: Option<(usize, u32)> = None;
        let mut bindable_tie = false;
        for (i, driver) in self.drivers.iter().enumerate() {
            let driver = match driver {
                Some(d) => d,
                None => continue,
            };
            if let Some(score) = Self::match_score(driver, device) {
                match best {
                    None => best = Some((i, score)),
                    Some((_, s)) if score > s => {
                        best = Some((i, score));
                        best_tie = false;
                    }
                    Some((_, s)) if score == s => best_tie = true,
                    _ => {}
                }
                // A design-only or capability-denied best match
                // must not shadow a lower-scoring driver that can
                // actually bind under current policy.
                if driver.stage != DriverStage::DesignOnly && granted.contains(driver.requires) {
                    match best_bindable {
                        None => best_bindable = Some((i, score)),
                        Some((_, s)) if score > s => {
                            best_bindable = Some((i, score));
                            bindable_tie = false;
                        }
                        Some((_, s)) if score == s => bindable_tie = true,
                        _ => {}
                    }
                }
            }
        }
        if let Some((i, score)) = best_bindable {
            if bindable_tie {
                return BindingState::Ambiguous { score };
            }
            return BindingState::Bound {
                driver: i,
                score,
                stage: self.drivers[i].unwrap().stage,
            };
        }
        match best {
            None => BindingState::Unmatched,
            // Nothing bindable and the top score is tied (e.g.
            // design-only vs capability-denied): registration
            // order must not decide which story is reported.
            Some((_, score)) if best_tie => BindingState::Ambiguous { score },
            Some((i, score)) => {
                let driver = self.drivers[i].unwrap();
                if driver.stage == DriverStage::DesignOnly {
                    BindingState::DesignOnly { driver: i, score }
                } else if granted.contains(driver.requires) {
                    BindingState::Bound {
                        driver: i,
                        score,
                        stage: driver.stage,
                    }
                } else {
                    BindingState::Denied {
                        driver: i,
                        missing: Capabilities(driver.requires.0 & !granted.0),
                    }
                }
            }
        }
    }
}

impl<const MAX_DRIVERS: usize, const MAX_DEVICES: usize> Default
    for Registry<MAX_DRIVERS, MAX_DEVICES>
{
    fn default() -> Self {
        Self::new()
    }
}

/// The prototype's built-in driver descriptors: two that actually
/// operate hardware today (serial + GOP, both in the boot crate) and
/// the roadmap drivers as design-only entries so matching/policy
/// behavior is exercised against the real intended set.
/// Keep in sync with docs/DRIVERS.md status table.
pub mod builtin {
    use super::*;
    use crate::pci::MatchRule;

    pub const SERIAL_16550: DriverDescriptor = DriverDescriptor {
        name: "serial-16550",
        bus: Bus::Platform,
        pci_rules: &[],
        named_id: "COM1",
        requires: Capabilities::PORT_IO,
        stage: DriverStage::Prototype,
    };

    pub const GOP_FRAMEBUFFER: DriverDescriptor = DriverDescriptor {
        name: "gop-framebuffer",
        bus: Bus::Platform,
        pci_rules: &[],
        named_id: "GOP",
        requires: Capabilities::MMIO,
        stage: DriverStage::Prototype,
    };

    static NVME_RULES: &[MatchRule] = &[MatchRule::class(0x01, 0x08, 0x02)];
    /// Probe-only: enumeration reads CAP/VS/CSTS from BAR0 and
    /// decodes them; the controller is not enabled and no queue
    /// exists. Operating it requires IRQ+DMA, hence the full
    /// capability set — binding is denied until IOMMU policy
    /// grants DMA, exactly as the registry test pins down.
    pub const NVME: DriverDescriptor = DriverDescriptor {
        name: "nvme",
        bus: Bus::Pci,
        pci_rules: NVME_RULES,
        named_id: "",
        requires: Capabilities::MMIO
            .union(Capabilities::IRQ)
            .union(Capabilities::DMA),
        stage: DriverStage::ProbeOnly,
    };

    static XHCI_RULES: &[MatchRule] = &[MatchRule::class(0x0C, 0x03, 0x30)];
    pub const XHCI: DriverDescriptor = DriverDescriptor {
        name: "xhci",
        bus: Bus::Pci,
        pci_rules: XHCI_RULES,
        named_id: "",
        requires: Capabilities::MMIO
            .union(Capabilities::IRQ)
            .union(Capabilities::DMA),
        stage: DriverStage::DesignOnly,
    };

    // Transitional (0x1000) and modern (0x1041) ids.
    static VIRTIO_NET_RULES: &[MatchRule] = &[
        MatchRule::exact(0x1AF4, 0x1000),
        MatchRule::exact(0x1AF4, 0x1041),
    ];
    /// Probe-only: vendor-capability walk + common-config feature
    /// read; no virtqueue is set up and DRIVER_OK is never set.
    pub const VIRTIO_NET: DriverDescriptor = DriverDescriptor {
        name: "virtio-net",
        bus: Bus::Pci,
        pci_rules: VIRTIO_NET_RULES,
        named_id: "",
        requires: Capabilities::MMIO
            .union(Capabilities::IRQ)
            .union(Capabilities::DMA),
        stage: DriverStage::ProbeOnly,
    };

    static VIRTIO_BLK_RULES: &[MatchRule] = &[
        MatchRule::exact(0x1AF4, 0x1001),
        MatchRule::exact(0x1AF4, 0x1042),
    ];
    pub const VIRTIO_BLK: DriverDescriptor = DriverDescriptor {
        name: "virtio-blk",
        bus: Bus::Pci,
        pci_rules: VIRTIO_BLK_RULES,
        named_id: "",
        requires: Capabilities::MMIO
            .union(Capabilities::IRQ)
            .union(Capabilities::DMA),
        stage: DriverStage::ProbeOnly,
    };

    /// Prototype: the boot shell runs the PS/2 keyboard on
    /// IRQ1 via the IOAPIC (set-1 decode in core `ps2`).
    pub const PS2_KEYBOARD: DriverDescriptor = DriverDescriptor {
        name: "ps2-keyboard",
        bus: Bus::Platform,
        pci_rules: &[],
        named_id: "PS2KBD",
        requires: Capabilities::PORT_IO.union(Capabilities::IRQ),
        stage: DriverStage::Prototype,
    };

    pub const ALL: &[DriverDescriptor] = &[
        SERIAL_16550,
        GOP_FRAMEBUFFER,
        NVME,
        XHCI,
        VIRTIO_NET,
        VIRTIO_BLK,
        PS2_KEYBOARD,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_with_builtins() -> Registry<16, 16> {
        let mut r = Registry::new();
        for d in builtin::ALL {
            r.register_driver(*d).unwrap();
        }
        r
    }

    fn pci_device(d0: u32, d8: u32, label: &'static str) -> DeviceDescriptor {
        DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: PciId::from_config_dwords(d0, d8),
            pci_address: Some(PciAddress::new(0, 0, 0, 0)),
            named_id: "",
            label,
        }
    }

    #[test]
    fn binds_platform_serial() {
        let mut r = registry_with_builtins();
        let dev = r
            .register_device(DeviceDescriptor {
                bus: Bus::Platform,
                pci_id: None,
                pci_address: None,
                named_id: "COM1",
                label: "com1",
            })
            .unwrap();
        match r.bind(dev, Capabilities::PORT_IO) {
            BindingState::Bound { driver, .. } => {
                assert_eq!(r.driver(driver).unwrap().name, "serial-16550")
            }
            other => panic!("expected Bound, got {other:?}"),
        }
    }

    #[test]
    fn dma_driver_denied_until_iommu_policy_grants_dma() {
        let mut r = registry_with_builtins();
        // Samsung NVMe: class 01/08 prog-if 02.
        let dev = r
            .register_device(pci_device(0xA804_144D, 0x0108_0200, "nvme0"))
            .unwrap();
        // Policy before IOMMU bring-up: MMIO+IRQ only.
        let early = Capabilities::MMIO.union(Capabilities::IRQ);
        match r.bind(dev, early) {
            BindingState::Denied { driver, missing } => {
                assert_eq!(r.driver(driver).unwrap().name, "nvme");
                assert_eq!(missing, Capabilities::DMA);
            }
            other => panic!("expected Denied, got {other:?}"),
        }
        // After IOMMU policy grants DMA, the same device binds.
        let full = early.union(Capabilities::DMA);
        assert!(matches!(r.bind(dev, full), BindingState::Bound { .. }));
    }

    #[test]
    fn unmatched_device_stays_unmatched() {
        let mut r = registry_with_builtins();
        // Audio device: no driver in the set claims class 04.
        let dev = r
            .register_device(pci_device(0x2668_8086, 0x0403_0000, "audio"))
            .unwrap();
        assert_eq!(
            r.bind(dev, Capabilities(0xFFFF_FFFF)),
            BindingState::Unmatched
        );
    }

    #[test]
    fn duplicate_driver_rejected() {
        let mut r = registry_with_builtins();
        assert_eq!(
            r.register_driver(builtin::SERIAL_16550),
            Err(RegistryError::DuplicateDriver("serial-16550"))
        );
    }

    #[test]
    fn forged_descriptors_rejected() {
        let mut r = Registry::<4, 4>::new();
        // Unknown capability bit.
        let mut d = builtin::SERIAL_16550;
        d.requires = Capabilities(1 << 20);
        assert_eq!(r.register_driver(d), Err(RegistryError::InvalidDescriptor));
        // PCI driver with no rules would match nothing / anything.
        let mut d = builtin::NVME;
        d.pci_rules = &[];
        assert_eq!(r.register_driver(d), Err(RegistryError::InvalidDescriptor));
        // PCI device with aliased address (device 32 masks to 0).
        let dev = DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: PciId::from_config_dwords(0xA804_144D, 0x0108_0200),
            pci_address: Some(PciAddress::new(0, 0, 32, 0)),
            named_id: "",
            label: "x",
        };
        assert_eq!(
            r.register_device(dev),
            Err(RegistryError::InvalidDescriptor)
        );
        // Platform device carrying a PCI identity.
        let dev = DeviceDescriptor {
            bus: Bus::Platform,
            pci_id: PciId::from_config_dwords(0xA804_144D, 0x0108_0200),
            pci_address: None,
            named_id: "COM1",
            label: "x",
        };
        assert_eq!(
            r.register_device(dev),
            Err(RegistryError::InvalidDescriptor)
        );
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    #[test]
    fn design_only_driver_never_binds() {
        let mut r = Registry::<16, 16>::new();
        for d in builtin::ALL {
            r.register_driver(*d).unwrap();
        }
        // xHCI is DesignOnly: even with every capability granted it
        // must not report Bound (false hardware support).
        let dev = r
            .register_device(DeviceDescriptor {
                bus: Bus::Pci,
                pci_id: PciId::from_config_dwords(0x1E31_8086, 0x0C03_3000),
                pci_address: Some(PciAddress::new(0, 0, 20, 0)),
                named_id: "",
                label: "xhci",
            })
            .unwrap();
        let all = Capabilities::MMIO
            .union(Capabilities::PORT_IO)
            .union(Capabilities::IRQ)
            .union(Capabilities::DMA)
            .union(Capabilities::FIRMWARE)
            .union(Capabilities::POWER);
        assert!(matches!(r.bind(dev, all), BindingState::DesignOnly { .. }));
    }
    #[test]
    fn duplicate_device_registration_rejected() {
        let mut r = Registry::<16, 16>::new();
        let dev = DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: PciId::from_config_dwords(0x100E_8086, 0x0200_0000),
            pci_address: Some(PciAddress::new(0, 0, 3, 0)),
            named_id: "",
            label: "nic",
        };
        r.register_device(dev).unwrap();
        // Same PCI address again: double-bind/double-probe.
        assert!(r.register_device(dev).is_err());
        let plat = DeviceDescriptor {
            bus: Bus::Platform,
            pci_id: None,
            pci_address: None,
            named_id: "COM1",
            label: "com1",
        };
        r.register_device(plat).unwrap();
        assert!(r.register_device(plat).is_err());
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    use super::*;
    use crate::pci::MatchRule;

    static EXACT_RULES: &[MatchRule] = &[MatchRule::exact(0x144D, 0xA804)];
    static CLASS_RULES: &[MatchRule] = &[MatchRule::class(0x01, 0x08, 0x02)];

    fn nvme_device(r: &mut Registry<16, 16>) -> usize {
        r.register_device(DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: PciId::from_config_dwords(0xA804_144D, 0x0108_0200),
            pci_address: Some(PciAddress::new(0, 0, 4, 0)),
            named_id: "",
            label: "nvme0",
        })
        .unwrap()
    }

    #[test]
    fn unbindable_best_match_does_not_shadow_bindable_driver() {
        // A design-only exact-match driver used to win over a
        // working class-match driver, leaving the device unbound
        // (and a denied exact match likewise shadowed a driver
        // whose capabilities policy did grant).
        let mut r = Registry::<16, 16>::new();
        r.register_driver(DriverDescriptor {
            name: "nvme-design",
            bus: Bus::Pci,
            pci_rules: EXACT_RULES,
            named_id: "",
            requires: Capabilities::NONE,
            stage: DriverStage::DesignOnly,
        })
        .unwrap();
        r.register_driver(DriverDescriptor {
            name: "nvme-class",
            bus: Bus::Pci,
            pci_rules: CLASS_RULES,
            named_id: "",
            requires: Capabilities::MMIO,
            stage: DriverStage::ProbeOnly,
        })
        .unwrap();
        let dev = nvme_device(&mut r);
        match r.bind(dev, Capabilities::MMIO) {
            BindingState::Bound { driver, .. } => {
                assert_eq!(r.driver(driver).unwrap().name, "nvme-class")
            }
            other => panic!("expected Bound nvme-class, got {other:?}"),
        }

        // Same shadowing through capability denial.
        let mut r = Registry::<16, 16>::new();
        r.register_driver(DriverDescriptor {
            name: "nvme-dma",
            bus: Bus::Pci,
            pci_rules: EXACT_RULES,
            named_id: "",
            requires: Capabilities::MMIO.union(Capabilities::DMA),
            stage: DriverStage::ProbeOnly,
        })
        .unwrap();
        r.register_driver(DriverDescriptor {
            name: "nvme-class",
            bus: Bus::Pci,
            pci_rules: CLASS_RULES,
            named_id: "",
            requires: Capabilities::MMIO,
            stage: DriverStage::ProbeOnly,
        })
        .unwrap();
        let dev = nvme_device(&mut r);
        assert!(matches!(
            r.bind(dev, Capabilities::MMIO),
            BindingState::Bound { .. }
        ));
        // With no bindable driver, denial is still reported
        // against the best match, not hidden as Unmatched.
        assert!(matches!(
            r.bind(dev, Capabilities::NONE),
            BindingState::Denied { .. }
        ));
    }

    #[test]
    fn duplicate_named_driver_and_hostile_strings_rejected() {
        let mut r = Registry::<16, 16>::new();
        r.register_driver(builtin::SERIAL_16550).unwrap();
        // A second driver claiming the same platform device
        // under a different name: first-wins tie shadowing.
        let mut shadow = builtin::SERIAL_16550;
        shadow.name = "serial-shadow";
        assert_eq!(
            r.register_driver(shadow),
            Err(RegistryError::InvalidDescriptor)
        );
        // Log-injection / unbounded strings in descriptors.
        let mut d = builtin::GOP_FRAMEBUFFER;
        d.name = "gop\nFAKE BOOT OK";
        assert_eq!(r.register_driver(d), Err(RegistryError::InvalidDescriptor));
        let dev = DeviceDescriptor {
            bus: Bus::Platform,
            pci_id: None,
            pci_address: None,
            named_id: "COM1\nFAKE",
            label: "com1",
        };
        assert_eq!(
            r.register_device(dev),
            Err(RegistryError::InvalidDescriptor)
        );
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::pci::MatchRule;

    fn pci_device(vendor: u16, device: u16) -> DeviceDescriptor {
        DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: Some(PciId {
                vendor,
                device,
                class: 0x02,
                subclass: 0,
                prog_if: 0,
                revision: 0,
            }),
            pci_address: Some(PciAddress::new(0, 0, 3, 0)),
            named_id: "",
            label: "0000:00:03.0",
        }
    }

    #[test]
    fn probe_only_bound_carries_stage_and_ties_are_ambiguous() {
        let mut r: Registry<8, 8> = Registry::new();
        for d in builtin::ALL {
            r.register_driver(*d).unwrap();
        }
        // NVMe with full policy: Bound but stage ProbeOnly.
        let dev = r
            .register_device(DeviceDescriptor {
                pci_id: Some(PciId {
                    vendor: 0x1B36,
                    device: 0x5845,
                    class: 0x01,
                    subclass: 0x08,
                    prog_if: 0x02,
                    revision: 0,
                }),
                ..pci_device(0x1B36, 0x5845)
            })
            .unwrap();
        let all = Capabilities(0x3F);
        match r.bind(dev, all) {
            BindingState::Bound { stage, .. } => {
                assert_eq!(stage, DriverStage::ProbeOnly)
            }
            other => panic!("expected probe-only Bound, got {other:?}"),
        }
        // Unknown granted bits grant nothing.
        assert!(matches!(
            r.bind(dev, Capabilities(1 << 20)),
            BindingState::Denied { .. }
        ));
        // Two identical exact drivers tie: Ambiguous, not
        // first-registered-wins.
        let mut r: Registry<8, 8> = Registry::new();
        static RULES: &[MatchRule] = &[MatchRule::exact(0x8086, 0x100E)];
        for name in ["nic-a", "nic-b"] {
            r.register_driver(DriverDescriptor {
                name,
                bus: Bus::Pci,
                pci_rules: RULES,
                named_id: "",
                requires: Capabilities::MMIO,
                stage: DriverStage::Prototype,
            })
            .unwrap();
        }
        let dev = r.register_device(pci_device(0x8086, 0x100E)).unwrap();
        assert!(matches!(
            r.bind(dev, Capabilities::MMIO),
            BindingState::Ambiguous { .. }
        ));
    }

    #[test]
    fn descriptor_hygiene_and_cross_bus_duplicates() {
        let mut r: Registry<8, 8> = Registry::new();
        // Whitespace identities and empty labels are invalid.
        assert!(r
            .register_driver(DriverDescriptor {
                name: "   ",
                ..builtin::SERIAL_16550
            })
            .is_err());
        assert!(r
            .register_device(DeviceDescriptor {
                bus: Bus::Platform,
                pci_id: None,
                pci_address: None,
                named_id: "COM1 ",
                label: "com1",
            })
            .is_err());
        assert!(r
            .register_device(DeviceDescriptor {
                bus: Bus::Platform,
                pci_id: None,
                pci_address: None,
                named_id: "COM1",
                label: "",
            })
            .is_err());
        // Same named device under ACPI and Platform: duplicate.
        r.register_device(DeviceDescriptor {
            bus: Bus::Acpi,
            pci_id: None,
            pci_address: None,
            named_id: "PNP0501",
            label: "acpi serial",
        })
        .unwrap();
        assert_eq!(
            r.register_device(DeviceDescriptor {
                bus: Bus::Platform,
                pci_id: None,
                pci_address: None,
                named_id: "PNP0501",
                label: "platform serial",
            }),
            Err(RegistryError::DuplicateDevice)
        );
        // Device-only and duplicate rules are invalid descriptors.
        static BAD: &[MatchRule] = &[MatchRule {
            vendor: 0xFFFF,
            device: 0x100E,
            class: 0xFF,
            subclass: 0xFF,
            prog_if: 0xFF,
        }];
        static DUP: &[MatchRule] = &[
            MatchRule::exact(0x8086, 0x100E),
            MatchRule::exact(0x8086, 0x100E),
        ];
        for rules in [BAD, DUP] {
            assert!(r
                .register_driver(DriverDescriptor {
                    name: "bad-nic",
                    bus: Bus::Pci,
                    pci_rules: rules,
                    named_id: "",
                    requires: Capabilities::MMIO,
                    stage: DriverStage::Prototype,
                })
                .is_err());
        }
        // PS/2 keyboard is implemented in the shell: Prototype.
        assert_eq!(builtin::PS2_KEYBOARD.stage, DriverStage::Prototype);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    use crate::pci::{MatchRule, PciAddress, PciId};
    const RULES: &[MatchRule] = &[MatchRule::exact(0x8086, 0x100e)];
    fn driver(name: &'static str, stage: DriverStage, requires: Capabilities) -> DriverDescriptor {
        DriverDescriptor {
            name,
            bus: Bus::Pci,
            pci_rules: RULES,
            named_id: "",
            requires,
            stage,
        }
    }
    #[test]
    fn proof9_unbindable_tie_is_ambiguous_not_first_wins() {
        // Design-only vs capability-denied at the same score:
        // registration order must not decide which story the
        // caller is told.
        for order in [0, 1] {
            let mut reg = Registry::<4, 2>::new();
            let a = driver("design-nic", DriverStage::DesignOnly, Capabilities::NONE);
            let b = driver("denied-nic", DriverStage::Prototype, Capabilities::DMA);
            if order == 0 {
                reg.register_driver(a).unwrap();
                reg.register_driver(b).unwrap();
            } else {
                reg.register_driver(b).unwrap();
                reg.register_driver(a).unwrap();
            }
            let dev = reg
                .register_device(DeviceDescriptor {
                    bus: Bus::Pci,
                    pci_id: Some(PciId {
                        vendor: 0x8086,
                        device: 0x100e,
                        class: 0x02,
                        subclass: 0,
                        prog_if: 0,
                        revision: 0,
                    }),
                    pci_address: Some(PciAddress {
                        segment: 0,
                        bus: 0,
                        device: 3,
                        function: 0,
                    }),
                    named_id: "",
                    label: "0000:00:03.0",
                })
                .unwrap();
            assert!(
                matches!(
                    reg.bind(dev, Capabilities::NONE),
                    BindingState::Ambiguous { .. }
                ),
                "order {order}: {:?}",
                reg.bind(dev, Capabilities::NONE)
            );
        }
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    fn platform_driver(name: &'static str, named_id: &'static str) -> DriverDescriptor {
        DriverDescriptor {
            name,
            bus: Bus::Platform,
            pci_rules: &[],
            named_id,
            requires: Capabilities::PORT_IO,
            stage: DriverStage::Prototype,
        }
    }
    fn platform_device(named_id: &'static str) -> DeviceDescriptor {
        DeviceDescriptor {
            bus: Bus::Platform,
            pci_id: None,
            pci_address: None,
            named_id,
            label: "dev",
        }
    }

    #[test]
    fn proof28_named_identity_is_case_insensitive() {
        // ACPI _HID / platform names are case-insensitive
        // identities: "com1" must not shadow or double-register
        // "COM1", and a device reported in lower case still
        // binds the driver registered in upper case.
        let mut r = Registry::<8, 8>::new();
        r.register_driver(platform_driver("serial", "COM1"))
            .unwrap();
        assert!(r
            .register_driver(platform_driver("serial2", "com1"))
            .is_err());
        assert!(r
            .register_driver(platform_driver("SERIAL", "COM2"))
            .is_err());
        let dev = r.register_device(platform_device("com1")).unwrap();
        assert!(matches!(
            r.bind(dev, Capabilities::PORT_IO),
            BindingState::Bound { .. }
        ));
        assert_eq!(
            r.register_device(platform_device("COM1")),
            Err(RegistryError::DuplicateDevice)
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    use crate::pci::{PciAddress, PciId};
    fn pci_device(device: u8, label: &'static str) -> DeviceDescriptor {
        DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: Some(PciId {
                vendor: 0x8086,
                device: 0x100e,
                class: 0x02,
                subclass: 0,
                prog_if: 0,
                revision: 0,
            }),
            pci_address: Some(PciAddress::new(0, 0, device, 0)),
            named_id: "",
            label,
        }
    }
    #[test]
    fn proof34_duplicate_device_label_refused() {
        // Labels are the log identity ("0000:00:1f.2"): two
        // physical devices under one label make fault logs
        // ambiguous, the same reason duplicate driver names
        // and named devices are refused.
        let mut r = Registry::<8, 8>::new();
        r.register_device(pci_device(3, "nic-03")).unwrap();
        assert_eq!(
            r.register_device(pci_device(4, "nic-03")),
            Err(RegistryError::DuplicateDevice)
        );
        assert_eq!(
            r.register_device(pci_device(4, "NIC-03")),
            Err(RegistryError::DuplicateDevice)
        );
        r.register_device(pci_device(4, "nic-04")).unwrap();
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_register_device_absent_device_id_refused() {
        let mut r = Registry::<2, 2>::new();
        let d = DeviceDescriptor {
            bus: Bus::Pci,
            pci_id: Some(PciId {
                vendor: 0x8086,
                device: 0xFFFF,
                class: 0x06,
                subclass: 0,
                prog_if: 0,
                revision: 0,
            }),
            pci_address: Some(PciAddress::new(0, 0, 0, 0)),
            named_id: "",
            label: "0000:00:00.0",
        };
        assert_eq!(r.register_device(d), Err(RegistryError::InvalidDescriptor));
    }
}
