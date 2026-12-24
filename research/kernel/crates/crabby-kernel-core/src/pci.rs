//! PCI configuration-space decoding (pure functions).
//!
//! Config-space *access* (port I/O / ECAM MMIO) lives in the
//! hardware shell behind the [`ConfigSpace`] trait; everything
//! else — decoding, enumeration (bridge recursion, multi-function,
//! BAR sizing), capability walking, virtio/NVMe probe decode —
//! lives here and is unit-tested against a synthetic config space.
//! See `../../docs/DRIVERS.md` for the driver model this feeds.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciId {
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
}

impl PciId {
    /// Decode from config dwords 0x00 (vendor|device) and 0x08
    /// (revision|prog_if|subclass|class).
    pub fn from_config_dwords(d0: u32, d8: u32) -> Option<Self> {
        let vendor = (d0 & 0xFFFF) as u16;
        if vendor == 0xFFFF || vendor == 0 || (d0 >> 16) == 0xFFFF {
            // No device present (0 is not a vendor; device id
            // 0xFFFF is the absent-device readback too).
            return None;
        }
        Some(PciId {
            vendor,
            device: (d0 >> 16) as u16,
            revision: (d8 & 0xFF) as u8,
            prog_if: ((d8 >> 8) & 0xFF) as u8,
            subclass: ((d8 >> 16) & 0xFF) as u8,
            class: ((d8 >> 24) & 0xFF) as u8,
        })
    }

    /// Human-readable class name for boot logs. Only the classes the
    /// prototype's driver roadmap touches are named; the rest get a
    /// generic label rather than a pretend-complete table.
    pub fn class_name(&self) -> &'static str {
        match (self.class, self.subclass) {
            (0x01, 0x06) => "SATA/AHCI storage",
            (0x01, 0x08) => "NVMe storage",
            (0x01, _) => "mass storage",
            (0x02, 0x00) => "ethernet",
            (0x02, _) => "network",
            (0x03, _) => "display",
            (0x0C, 0x03) => "USB host controller",
            (0x06, _) => "bridge",
            _ => "other",
        }
    }

    pub fn is_nvme(&self) -> bool {
        // Prog-if 0x02 is NVM Express; 0x00 is vendor-specific.
        // Keep this in lockstep with the registry NVME rule so
        // probe code and binding never disagree about a device.
        self.class == 0x01 && self.subclass == 0x08 && self.prog_if == 0x02
    }
    pub fn is_xhci(&self) -> bool {
        self.class == 0x0C && self.subclass == 0x03 && self.prog_if == 0x30
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    Memory32,
    Memory64,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bar {
    pub kind: BarKind,
    /// Base address (for Memory64, combined with the next BAR dword
    /// by the caller via `Bar::combine64`).
    pub base: u64,
    pub prefetchable: bool,
}

/// Decode a raw BAR dword. Returns `None` for an unimplemented BAR
/// (reads as 0).
pub fn decode_bar(raw: u32) -> Option<Bar> {
    if raw == 0 {
        return None;
    }
    if raw & 0x1 != 0 {
        return Some(Bar {
            kind: BarKind::Io,
            base: (raw & 0xFFFF_FFFC) as u64,
            prefetchable: false,
        });
    }
    let kind = match (raw >> 1) & 0x3 {
        0 => BarKind::Memory32,
        2 => BarKind::Memory64,
        _ => return None, // reserved encoding
    };
    Some(Bar {
        kind,
        base: (raw & 0xFFFF_FFF0) as u64,
        prefetchable: raw & 0x8 != 0,
    })
}

impl Bar {
    pub fn combine64(&self, high_dword: u32) -> u64 {
        // Only a Memory64 BAR has a high dword; combining any
        // other kind would invent address bits.
        if self.kind != BarKind::Memory64 {
            return self.base;
        }
        self.base | ((high_dword as u64) << 32)
    }
}

/// BAR size from the standard probe: write all-ones, read back the
/// mask, size = ~(mask & address_bits) + 1. Pure so the arithmetic
/// (a classic off-by-one source) is tested without hardware.
pub fn bar_size_from_probe_mask(kind: BarKind, readback: u32) -> u64 {
    let addr_mask = match kind {
        BarKind::Io => readback & 0xFFFF_FFFC,
        _ => readback & 0xFFFF_FFF0,
    };
    if addr_mask == 0 {
        return 0;
    }
    // A real BAR mask is contiguous high ones: size is a power
    // of two. A hostile/broken readback with holes would
    // otherwise invent a non-power-of-two size callers align to.
    let size = (!addr_mask as u64) + 1;
    if !size.is_power_of_two() {
        return 0;
    }
    size
}

/// Driver match rule: exact vendor/device, or class-based.
/// `0xFFFF`/`0xFF` fields are wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchRule {
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
}

impl MatchRule {
    pub const fn exact(vendor: u16, device: u16) -> Self {
        MatchRule {
            vendor,
            device,
            class: 0xFF,
            subclass: 0xFF,
            prog_if: 0xFF,
        }
    }
    pub const fn class(class: u8, subclass: u8, prog_if: u8) -> Self {
        MatchRule {
            vendor: 0xFFFF,
            device: 0xFFFF,
            class,
            subclass,
            prog_if,
        }
    }

    /// Rule shape that can mean something: not all-wildcard,
    /// vendor not 0 (absent device), and a specific device id
    /// only with a specific vendor (device ids are per-vendor).
    pub const fn is_valid(&self) -> bool {
        !(self.vendor == 0xFFFF
            && self.device == 0xFFFF
            && self.class == 0xFF
            && self.subclass == 0xFF
            && self.prog_if == 0xFF)
            && self.vendor != 0
            && !(self.vendor == 0xFFFF && self.device != 0xFFFF)
    }

    /// Match score: higher wins when several drivers claim a device.
    /// Exact ID > class+subclass+prog_if > class+subclass > class.
    /// `None` = no match.
    pub fn score(&self, id: &PciId) -> Option<u32> {
        if id.vendor == 0xFFFF || id.vendor == 0 {
            return None; // absent device matches nothing
        }
        // An invalid rule (all-wildcard, dead vendor, or
        // device-only) matches nothing, not everything.
        if !self.is_valid() {
            return None;
        }
        // Every specific (non-wildcard) field must match, even
        // when a coarser field is wildcard: nesting the checks
        // would let e.g. {vendor:*, device:X} match any device.
        let mut score = 0u32;
        if self.vendor != 0xFFFF {
            if self.vendor != id.vendor {
                return None;
            }
            score += 100;
        }
        if self.device != 0xFFFF {
            if self.device != id.device {
                return None;
            }
            score += 100;
        }
        if self.class != 0xFF {
            if self.class != id.class {
                return None;
            }
            score += 10;
        }
        if self.subclass != 0xFF {
            if self.subclass != id.subclass {
                return None;
            }
            score += 10;
        }
        if self.prog_if != 0xFF {
            if self.prog_if != id.prog_if {
                return None;
            }
            score += 10;
        }
        Some(score)
    }
}

// ---- enumeration (config-space access abstracted) ----
//
// The algorithm lives here, generic over a `ConfigSpace` the
// hardware shell implements (legacy CF8/CFC port I/O and/or ECAM
// MMIO from ACPI MCFG). That split means bridge recursion,
// multi-function handling, BAR sizing, and capability walking are
// host-tested against a synthetic config space, and the shell is
// only the two register accesses that cannot be tested without
// booting. Enumeration is read-mostly: the only writes are the
// standard BAR-size probe (all-ones, read mask, restore original,
// with memory/IO decode temporarily cleared in the command
// register) and they are restored before returning. No BAR is
// assigned or moved: firmware pre-assigns on every platform we
// target today, and resource assignment for unconfigured devices
// is a separate, harder rung (see docs/DRIVERS.md).

/// PCI address (segment:bus:device.function). Segment is 0 on
/// single-root-complex machines (all of QEMU q35); MCFG can describe
/// more on real servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciAddress {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciAddress {
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        PciAddress {
            segment,
            bus,
            device,
            function,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.device < 32 && self.function < 8
    }

    /// Value for the legacy CONFIG_ADDRESS port (0xCF8): enable bit,
    /// bus/device/function, dword-aligned register offset. Legacy
    /// access cannot reach offsets >= 256 or segments != 0, which
    /// is exactly what ECAM exists for.
    /// `None` when the address/offset cannot be encoded without
    /// aliasing another device/register (device >= 32, function
    /// >= 8, unaligned offset, offset >= 256, segment != 0):
    /// masking would silently access the wrong function.
    pub const fn cf8_value(&self, offset: u16) -> Option<u32> {
        if self.segment != 0
            || self.device >= 32
            || self.function >= 8
            || offset >= 256
            || offset % 4 != 0
        {
            return None;
        }
        Some(
            0x8000_0000
                | ((self.bus as u32) << 16)
                | ((self.device as u32) << 11)
                | ((self.function as u32) << 8)
                | (offset as u32),
        )
    }

    /// Byte offset into an ECAM window (1 MiB per bus: 32 devices x
    /// 8 functions x 4 KiB config space). `bus` here is relative
    /// to the window's start bus. `None` on aliasing inputs, as
    /// with [`PciAddress::cf8_value`]; ECAM offsets go to 4092.
    pub const fn ecam_offset(&self, offset: u16) -> Option<u64> {
        if self.device >= 32 || self.function >= 8 || offset >= 4096 || offset % 4 != 0 {
            return None;
        }
        Some(
            ((self.bus as u64) << 20)
                | ((self.device as u64) << 15)
                | ((self.function as u64) << 12)
                | (offset as u64),
        )
    }
}

/// Config-space access, implemented by the hardware shell.
/// `offset` is a byte offset, dword-aligned by the caller.
pub trait ConfigSpace {
    fn read32(&mut self, addr: PciAddress, offset: u16) -> u32;
    fn write32(&mut self, addr: PciAddress, offset: u16, value: u32);
}

pub mod command {
    pub const IO_SPACE: u16 = 1 << 0;
    pub const MEMORY_SPACE: u16 = 1 << 1;
    pub const BUS_MASTER: u16 = 1 << 2;
    pub const INTERRUPT_DISABLE: u16 = 1 << 10;

    /// Command/status dword to write to enable memory decode for
    /// probing: MEMORY_SPACE set, BUS_MASTER cleared (a probe must
    /// never leave DMA enabled on a device it is about to touch),
    /// other command bits preserved, status half ZERO — status
    /// bits are write-1-to-clear, so writing back the read status
    /// would clear pending error bits the kernel never saw.
    pub fn enable_memory_decode_value(cmd_status: u32) -> u32 {
        let command = (cmd_status & 0xFFFF) as u16;
        ((command | MEMORY_SPACE) & !BUS_MASTER) as u32
    }
}

/// Validated MMIO window inside a BAR: `Some(base + offset)` only
/// for a sized memory BAR (kind, live slot, power-of-two size,
/// size-aligned base, no wrap) fully containing
/// `[offset, offset+len)`. An unsized BAR (size 0 = sizing
/// skipped/failed) is not a window a probe may dereference.
pub fn bar_window(
    bar: &BarInfo,
    bar_count: u8,
    index: usize,
    offset: u64,
    len: u64,
) -> Option<u64> {
    if bar.kind == BarKind::Io
        || len == 0
        || index >= (bar_count as usize).min(6)
        // A Memory64 BAR in the last live slot has no high dword;
        // probe_bars/first_memory_bar reject it, so must this.
        || (bar.kind == BarKind::Memory64 && index + 1 >= (bar_count as usize).min(6))
        || bar.base == 0
        || bar.size < 16
        || !bar.size.is_power_of_two()
        || bar.base % bar.size != 0
        || bar.base.checked_add(bar.size).is_none()
        || offset.checked_add(len).is_none_or(|end| end > bar.size)
    {
        return None;
    }
    bar.base.checked_add(offset)
}

pub mod cap_id {
    pub const POWER_MANAGEMENT: u8 = 0x01;
    pub const MSI: u8 = 0x05;
    pub const VENDOR_SPECIFIC: u8 = 0x09;
    pub const PCIE: u8 = 0x10;
    pub const MSI_X: u8 = 0x11;
}

/// One decoded + (optionally) sized BAR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarInfo {
    pub kind: BarKind,
    pub base: u64,
    /// Size from the all-ones probe; 0 when sizing was skipped or
    /// the BAR is unimplemented.
    pub size: u64,
    pub prefetchable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub address: PciAddress,
    pub id: PciId,
    /// Header layout (bits 0..7 of 0x0E; bit 7 = multi-function,
    /// already consumed by enumeration).
    pub header_type: u8,
    pub command: u16,
    pub status: u16,
    pub bars: [Option<BarInfo>; 6],
    /// BAR slots valid for this header type (6 type-0, 2 bridge).
    pub bar_count: u8,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
    /// First capability offset, 0 = no capability list.
    pub cap_ptr: u8,
    /// For bridges (header type 1): secondary bus number, else 0.
    pub secondary_bus: u8,
    /// For bridges: subordinate (last downstream) bus, else 0.
    pub subordinate_bus: u8,
}

impl BarInfo {
    /// A BAR window a driver may actually dereference/map:
    /// assigned (non-zero), sized, size-aligned, no wrap.
    /// Enumeration stores unassigned/misaligned BARs with
    /// `size == 0` or base 0; this is the check consumers use.
    pub fn is_usable(&self) -> bool {
        self.base != 0
            && self.size >= 4
            && self.size.is_power_of_two()
            && self.base % self.size == 0
            && self.base.checked_add(self.size).is_some()
            // I/O space is 64 KiB: a base/size past it would alias
            // real ports when truncated to a u16 port number.
            && (self.kind != BarKind::Io
                || self.base.checked_add(self.size).is_some_and(|e| e <= 0x1_0000))
    }
}

impl PciDevice {
    pub const EMPTY: Self = PciDevice {
        address: PciAddress::new(0, 0, 0, 0),
        id: PciId {
            vendor: 0xFFFF,
            device: 0,
            class: 0,
            subclass: 0,
            prog_if: 0,
            revision: 0,
        },
        header_type: 0,
        command: 0,
        status: 0,
        bars: [None; 6],
        bar_count: 0,
        subsystem_vendor: 0,
        subsystem_device: 0,
        interrupt_line: 0,
        interrupt_pin: 0,
        cap_ptr: 0,
        secondary_bus: 0,
        subordinate_bus: 0,
    };

    /// First memory BAR with a non-zero base, as (index, info).
    /// NVMe/virtio-modern register blocks live behind one of these.
    pub fn first_memory_bar(&self) -> Option<(usize, BarInfo)> {
        // Only bar_count slots are live for this header type, and
        // a hand-built BarInfo must look like decode_bar/probe
        // output: aligned base, power-of-two size, no wrap.
        let live = (self.bar_count as usize).min(self.bars.len());
        self.bars[..live]
            .iter()
            .enumerate()
            .find_map(|(i, b)| match b {
                Some(info)
                    if info.kind != BarKind::Io
                        && info.base != 0
                        && info.base % 16 == 0
                        && !(info.kind == BarKind::Memory64 && i + 1 >= live)
                        && info.size >= 16
                        && info.size.is_power_of_two()
                        && info.base % info.size == 0
                        && info.base.checked_add(info.size).is_some() =>
                {
                    Some((i, *info))
                }
                _ => None,
            })
    }
}

/// Usable-BAR intervals the plain [`enumerate`] wrapper can
/// count exactly with its on-stack scratch. Callers with a
/// larger inventory pass their own scratch to
/// [`enumerate_with_scratch`]; past the scratch size the
/// count covers the collected prefix and
/// `bar_overlaps_incomplete` is set, never a silent partial
/// count presented as complete.
pub const MAX_BAR_OVERLAP_BARS: usize = 1024;

/// One usable BAR window, collected into caller scratch for
/// the sort/sweep overlap count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarInterval {
    /// I/O space (true) vs memory space (false): windows in
    /// different spaces never overlap.
    pub io: bool,
    pub start: u64,
    pub end: u64,
}

impl BarInterval {
    pub const EMPTY: Self = BarInterval {
        io: false,
        start: 0,
        end: 0,
    };
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnumStats {
    pub devices: usize,
    /// Devices found beyond `out` capacity (counted, not stored).
    pub truncated: usize,
    pub bridges: usize,
    pub buses_scanned: usize,
    /// Bridge subtrees not scanned (already-visited bus, depth
    /// limit, or invalid primary/secondary/subordinate window).
    /// Non-zero means the inventory is known-incomplete.
    pub buses_dropped: usize,
    /// Devices with unknown header types, bad interrupt pins,
    /// or out-of-range capability pointers (recorded, fields
    /// sanitized, never trusted as-is).
    pub header_anomalies: usize,
    /// Pairs of usable BAR windows (same address space) that
    /// overlap: two devices claiming one window is a firmware
    /// assignment bug no driver may paper over.
    pub bar_overlaps: usize,
    /// True when usable BARs exceeded the overlap scratch:
    /// `bar_overlaps` then covers only the collected prefix
    /// and must not be read as "no overlaps" for the rest.
    pub bar_overlaps_incomplete: bool,
    /// BAR/command restore readback mismatches after sizing.
    pub restore_mismatches: usize,
}

fn probe_bars<C: ConfigSpace>(
    cfg: &mut C,
    addr: PciAddress,
    header_type: u8,
    command: u16,
    size_bars: bool,
    restore_mismatches: &mut usize,
) -> ([Option<BarInfo>; 6], u8) {
    let bar_count: u8 = match header_type & 0x7F {
        0 => 6,
        1 => 2,
        // Unknown header type: BAR layout is undefined (CardBus
        // type 2 has one BAR at a different meaning). Claim no
        // BARs rather than sizing registers we cannot name.
        _ => 0,
    };
    let mut bars = [None; 6];
    let mismatches_before = *restore_mismatches;
    // BAR sizing writes all-ones into BARs; decode must be off or
    // the device would briefly claim the top of the address space.
    let decode_was_on =
        command & (command::IO_SPACE | command::MEMORY_SPACE | command::BUS_MASTER) != 0;
    if size_bars && decode_was_on {
        // Bus-master too: all-ones BARs on a DMA-enabled device
        // must not be a window it can act through.
        let cleared =
            (command & !(command::IO_SPACE | command::MEMORY_SPACE | command::BUS_MASTER)) as u32;
        // Status half is write-1-to-clear: writing the read-back
        // status would clear pending error bits. Write zeros.
        cfg.write32(addr, 0x04, cleared);
    }
    let mut i = 0usize;
    while i < bar_count as usize {
        let offset = 0x10 + (i as u16) * 4;
        let raw = cfg.read32(addr, offset);
        if let Some(bar) = decode_bar(raw) {
            if bar.kind == BarKind::Memory64 && i + 1 >= bar_count as usize {
                // 64-bit BAR in the last slot has no high dword;
                // sizing it as 32-bit would invent a base/size.
                i += 1;
                continue;
            }
            let (mut base, mut size) = (bar.base, 0u64);
            if bar.kind == BarKind::Memory64 && i + 1 < bar_count as usize {
                let high_raw = cfg.read32(addr, offset + 4);
                base = bar.combine64(high_raw);
                if size_bars {
                    cfg.write32(addr, offset, 0xFFFF_FFFF);
                    cfg.write32(addr, offset + 4, 0xFFFF_FFFF);
                    let mask_lo = cfg.read32(addr, offset);
                    let mask_hi = cfg.read32(addr, offset + 4);
                    cfg.write32(addr, offset, raw);
                    cfg.write32(addr, offset + 4, high_raw);
                    if cfg.read32(addr, offset) != raw || cfg.read32(addr, offset + 4) != high_raw {
                        *restore_mismatches += 1;
                    }
                    let lo_size = bar_size_from_probe_mask(bar.kind, mask_lo);
                    // A 64-bit BAR whose size fits in 32 bits reads
                    // back all-ones in the high mask; larger BARs
                    // encode the size across both dwords.
                    size = if mask_hi == 0xFFFF_FFFF {
                        lo_size
                    } else {
                        let mask = ((mask_hi as u64) << 32) | ((mask_lo & 0xFFFF_FFF0) as u64);
                        let size = (!mask).wrapping_add(1);
                        if mask == 0 || !size.is_power_of_two() {
                            0
                        } else {
                            size
                        }
                    };
                }
                bars[i] = Some(sanitized_bar(bar.kind, base, size, bar.prefetchable));
                i += 2; // high dword consumed
                continue;
            }
            if size_bars {
                cfg.write32(addr, offset, 0xFFFF_FFFF);
                let mask = cfg.read32(addr, offset);
                cfg.write32(addr, offset, raw);
                if cfg.read32(addr, offset) != raw {
                    *restore_mismatches += 1;
                }
                size = bar_size_from_probe_mask(bar.kind, mask);
            }
            bars[i] = Some(sanitized_bar(bar.kind, base, size, bar.prefetchable));
        }
        i += 1;
    }
    // Restore decode/bus-master only if every BAR read back as
    // its original value. A BAR that would not restore (still
    // holding the sizing mask) must stay decode-off and
    // DMA-off: re-enabling would let the device claim the top
    // of the address space with bus-mastering on. The mismatch
    // count tells the caller why the device was left quiesced.
    if size_bars && decode_was_on && *restore_mismatches == mismatches_before {
        cfg.write32(addr, 0x04, command as u32);
        // Snapshot-restore is not verified restore: read the
        // command half back and count a device/firmware that
        // changed decode or bus-master under us.
        let readback = (cfg.read32(addr, 0x04) & 0xFFFF) as u16;
        let bits = command::IO_SPACE | command::MEMORY_SPACE | command::BUS_MASTER;
        if readback & bits != command & bits {
            *restore_mismatches += 1;
        }
    }
    (bars, bar_count)
}

/// A sized BAR whose base is misaligned for its size or whose
/// window wraps is not a window: keep the base for the log,
/// zero the size so no consumer treats it as dereferenceable.
/// Base 0 with a probed size is an unassigned BAR (kept, for a
/// future assignment rung; `BarInfo::is_usable` is false).
fn sanitized_bar(kind: BarKind, base: u64, size: u64, prefetchable: bool) -> BarInfo {
    let size = if size != 0
        && base != 0
        && (!size.is_power_of_two()
            || base % size != 0
            || base.checked_add(size).is_none()
            // I/O BAR window past the 64 KiB port space.
            || (kind == BarKind::Io
                && base.checked_add(size).is_some_and(|e| e > 0x1_0000)))
    {
        0
    } else if kind == BarKind::Io && size > 0x1_0000 {
        0 // no I/O BAR can be larger than the port space
    } else {
        size
    };
    BarInfo {
        kind,
        base,
        size,
        prefetchable,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_bus<C: ConfigSpace>(
    cfg: &mut C,
    segment: u16,
    bus: u8,
    // Highest bus number the parent bridge's subordinate window
    // allows below this bus; a child bridge claiming buses past
    // it is claiming another subtree's (or segment's) buses.
    subordinate_limit: u8,
    size_bars: bool,
    out: &mut [PciDevice],
    stats: &mut EnumStats,
    visited: &mut [u64; 4],
    depth: usize,
) {
    // A bridge pointing at an already-scanned bus (firmware bug or
    // loop) must not recurse forever; depth is belt-and-braces.
    // Either way the dropped subtree is counted: an inventory
    // that silently omits a bus is false-complete.
    let bit = 1u64 << (bus % 64);
    if visited[(bus / 64) as usize] & bit != 0 || depth > 16 {
        stats.buses_dropped += 1;
        return;
    }
    visited[(bus / 64) as usize] |= bit;
    stats.buses_scanned += 1;

    for device in 0..32u8 {
        let addr0 = PciAddress::new(segment, bus, device, 0);
        let fn0_present = PciId::from_config_dwords(cfg.read32(addr0, 0x00), 0).is_some();
        // Multi-function bit lives on function 0. If function 0
        // is absent, still probe 1..8: a device hiding behind a
        // missing function 0 must not be invisible. (When fn0 is
        // present and not multi-function, extra functions may
        // alias fn0, so they are not scanned.)
        let functions = if !fn0_present {
            8
        } else if (cfg.read32(addr0, 0x0C) >> 16) & 0x80 != 0 {
            8
        } else {
            1
        };
        for function in 0..functions {
            let addr = PciAddress::new(segment, bus, device, function);
            let d0 = cfg.read32(addr, 0x00);
            let Some(id) = PciId::from_config_dwords(d0, cfg.read32(addr, 0x08)) else {
                continue;
            };
            let cmd_status = cfg.read32(addr, 0x04);
            let command = (cmd_status & 0xFFFF) as u16;
            let status = (cmd_status >> 16) as u16;
            let header_type = ((cfg.read32(addr, 0x0C) >> 16) & 0x7F) as u8;
            if header_type > 1 {
                // Unknown layout (e.g. CardBus type 2): record
                // the device, trust no BAR/cap/interrupt offsets.
                stats.header_anomalies += 1;
            }
            let (bars, bar_count) = probe_bars(
                cfg,
                addr,
                header_type,
                command,
                size_bars,
                &mut stats.restore_mismatches,
            );
            let interrupt = if header_type <= 1 {
                cfg.read32(addr, 0x3C)
            } else {
                0
            };
            let mut interrupt_pin = ((interrupt >> 8) & 0xFF) as u8;
            if interrupt_pin > 4 {
                // Only pins 0 (none) ..= 4 (INTD) exist.
                stats.header_anomalies += 1;
                interrupt_pin = 0;
            }
            let (sub_vendor, sub_device) = if header_type == 0 {
                let s = cfg.read32(addr, 0x2C);
                ((s & 0xFFFF) as u16, (s >> 16) as u16)
            } else {
                (0, 0)
            };
            let mut cap_ptr = if status & (1 << 4) != 0 && header_type <= 1 {
                (cfg.read32(addr, 0x34) & 0xFC) as u8
            } else {
                0
            };
            if cap_ptr != 0 && cap_ptr < 0x40 {
                // Capability list cannot live in the header.
                stats.header_anomalies += 1;
                cap_ptr = 0;
            }
            // Bridge bus window: primary | secondary | subordinate.
            let (secondary_bus, subordinate_bus, bridge_window_ok) = if header_type == 1 {
                let w = cfg.read32(addr, 0x18);
                let primary = (w & 0xFF) as u8;
                let secondary = ((w >> 8) & 0xFF) as u8;
                let subordinate = ((w >> 16) & 0xFF) as u8;
                // Secondary must lie inside the parent window:
                // above this bus (descendant buses are numbered
                // past their ancestors; a secondary at or below
                // the primary claims buses no bridge here
                // routes to) and subordinate within the limit.
                let ok = primary == bus
                    && secondary > bus
                    && secondary <= subordinate
                    && subordinate <= subordinate_limit;
                (secondary, subordinate, ok)
            } else {
                (0, 0, false)
            };
            let dev = PciDevice {
                address: addr,
                id,
                header_type,
                command,
                status,
                bars,
                bar_count,
                subsystem_vendor: sub_vendor,
                subsystem_device: sub_device,
                interrupt_line: (interrupt & 0xFF) as u8,
                interrupt_pin,
                cap_ptr,
                secondary_bus,
                subordinate_bus,
            };
            if stats.devices < out.len() {
                out[stats.devices] = dev;
                stats.devices += 1;
            } else {
                stats.truncated += 1;
            }
            if header_type == 1 {
                stats.bridges += 1;
                if bridge_window_ok {
                    scan_bus(
                        cfg,
                        segment,
                        secondary_bus,
                        subordinate_bus,
                        size_bars,
                        out,
                        stats,
                        visited,
                        depth + 1,
                    );
                } else {
                    stats.buses_dropped += 1;
                }
            }
        }
    }
}

/// Enumerate one segment starting at `start_bus`, recursing
/// through PCI-PCI bridges. Fixed-capacity output; overflow
/// is counted in `truncated`, dropped bridge subtrees in
/// `buses_dropped`, never silently omitted. `size_bars` runs
/// the all-ones BAR probe (writes, all restored and
/// readback-verified).
///
/// The cross-device BAR-overlap count is exact for the whole
/// stored inventory, however large: usable BAR windows are
/// collected into `scratch`, sorted by (space, start), and
/// each window's overlapping successors are counted by
/// binary search — O(n log n) in usable BARs, replacing the
/// quadratic pair pass that had to cap at 512 devices and
/// flag the rest incomplete. If usable BARs exceed
/// `scratch`, the count covers the collected prefix and
/// `bar_overlaps_incomplete` says so.
pub fn enumerate_with_scratch<C: ConfigSpace>(
    cfg: &mut C,
    segment: u16,
    start_bus: u8,
    size_bars: bool,
    out: &mut [PciDevice],
    scratch: &mut [BarInterval],
) -> EnumStats {
    let mut stats = EnumStats::default();
    let mut visited = [0u64; 4];
    scan_bus(
        cfg,
        segment,
        start_bus,
        u8::MAX,
        size_bars,
        out,
        &mut stats,
        &mut visited,
        0,
    );
    // Collect usable BAR windows from the stored inventory:
    // two windows in the same address space claiming the
    // same bytes is a firmware assignment bug. Only live
    // bar_count slots are examined.
    let stored = stats.devices.min(out.len());
    let mut collected = 0usize;
    for dev in &out[..stored] {
        let live = (dev.bar_count as usize).min(dev.bars.len());
        for bar in dev.bars[..live].iter().flatten() {
            if !bar.is_usable() {
                continue;
            }
            if collected == scratch.len() {
                stats.bar_overlaps_incomplete = true;
                continue;
            }
            scratch[collected] = BarInterval {
                io: bar.kind == BarKind::Io,
                start: bar.base,
                end: bar.base + bar.size,
            };
            collected += 1;
        }
    }
    let intervals = &mut scratch[..collected];
    intervals.sort_unstable_by_key(|b| (b.io, b.start, b.end));
    // Sorted by start within each space, window i overlaps
    // exactly the successors j with start_j < end_i (their
    // end_j > start_j >= start_i settles the other half of
    // the overlap test), so each count is one binary search.
    for i in 0..intervals.len() {
        let (io, end) = (intervals[i].io, intervals[i].end);
        let successors = intervals[i + 1..].partition_point(|b| b.io == io && b.start < end);
        stats.bar_overlaps += successors;
    }
    stats
}

/// [`enumerate_with_scratch`] with on-stack scratch for
/// [`MAX_BAR_OVERLAP_BARS`] usable BARs (exact well past any
/// real inventory; boot code with a tight stack should pass
/// BSS scratch to `enumerate_with_scratch` instead).
pub fn enumerate<C: ConfigSpace>(
    cfg: &mut C,
    segment: u16,
    start_bus: u8,
    size_bars: bool,
    out: &mut [PciDevice],
) -> EnumStats {
    let mut scratch = [BarInterval::EMPTY; MAX_BAR_OVERLAP_BARS];
    enumerate_with_scratch(cfg, segment, start_bus, size_bars, out, &mut scratch)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub id: u8,
    pub offset: u8,
}

/// Walk the standard capability list. Bounded and cycle-safe:
/// firmware/device bugs producing a loop terminate the walk
/// instead of hanging boot. Returns `(count, incomplete)` where
/// `incomplete` is true when the list was truncated (output
/// full) or broken (cycle, reserved id, unaligned/out-of-range
/// pointer, capability overlapping an earlier one) — a prefix
/// must never be mistaken for the whole list.
pub fn walk_capabilities<C: ConfigSpace>(
    cfg: &mut C,
    addr: PciAddress,
    cap_ptr: u8,
    out: &mut [Capability],
) -> (usize, bool) {
    if !addr.is_valid() || cap_ptr % 4 != 0 {
        return (0, cap_ptr != 0); // aliased address / unaligned pointer
    }
    let mut count = 0usize;
    let mut seen = [0u64; 4]; // cap starts, 4-aligned: 64 slots
    let mut claimed = [0u64; 4]; // bytes claimed by known-length caps
    let mut seen_msi = false;
    let mut seen_msix = false;
    let mut seen_pcie = false;
    let mut seen_pm = false;
    let mut offset = cap_ptr;
    let mut incomplete = false;
    while offset >= 0x40 {
        if offset > 0xFC {
            incomplete = true; // structure crosses legacy config
            break;
        }
        let slot = (offset / 4) as usize;
        if seen[slot / 64] & (1u64 << (slot % 64)) != 0 {
            incomplete = true; // cycle
            break;
        }
        if claimed[slot / 64] & (1u64 << (slot % 64)) != 0 {
            incomplete = true; // starts inside an earlier cap
            break;
        }
        seen[slot / 64] |= 1u64 << (slot % 64);
        let header = cfg.read32(addr, offset as u16);
        let id = (header & 0xFF) as u8;
        if id == 0xFF || id == 0 {
            incomplete = true; // absent / reserved id mid-list
            break;
        }
        // A function has at most one MSI and one MSI-X
        // capability, and their control encodings must be
        // legal: a duplicate or a reserved encoding makes the
        // inventory ambiguous, not a longer clean list. A
        // vendor cap must at least cover its own header
        // (id/next/length) for its extent to mean anything.
        let ctrl = (header >> 16) as u16;
        let bogus = match id {
            cap_id::MSI => seen_msi || decode_msi_control(ctrl).is_none(),
            cap_id::MSI_X => seen_msix || ctrl & 0x3800 != 0,
            // One PCIe / power-management structure per function,
            // like MSI/MSI-X: a second is ambiguous inventory.
            cap_id::PCIE => seen_pcie,
            cap_id::POWER_MANAGEMENT => seen_pm,
            cap_id::VENDOR_SPECIFIC => ((header >> 16) & 0xFF) < 3,
            _ => false,
        };
        if bogus {
            incomplete = true;
            break;
        }
        seen_msi |= id == cap_id::MSI;
        seen_msix |= id == cap_id::MSI_X;
        seen_pcie |= id == cap_id::PCIE;
        seen_pm |= id == cap_id::POWER_MANAGEMENT;
        // Claim the structure's bytes when its length is known:
        // vendor caps carry a length byte; MSI/MSI-X lengths
        // follow from their control registers.
        let cap_len: usize = match id {
            cap_id::VENDOR_SPECIFIC => ((header >> 16) & 0xFF) as usize,
            cap_id::MSI => {
                let ctrl = (header >> 16) as u16;
                let mut len = 8usize;
                if ctrl & (1 << 7) != 0 {
                    len += 4; // 64-bit address
                }
                len += 4; // message data dword
                if ctrl & (1 << 8) != 0 {
                    len += 8; // mask + pending
                }
                len
            }
            cap_id::MSI_X => 12,
            // Fixed-size structures: claiming only the header
            // dword let the next pointer land inside the real
            // structure and still read as a clean list.
            cap_id::POWER_MANAGEMENT => 8,
            cap_id::PCIE => 0x3C, // through Device Capabilities 2 era minimum
            _ => 4,
        };
        if offset as usize + cap_len > 256 {
            incomplete = true;
            break;
        }
        // Extent overlap, not just start-inside: a cap whose body
        // extends over an earlier cap is the same ambiguity.
        if (slot..slot + cap_len.div_ceil(4)).any(|s| claimed[s / 64] & (1u64 << (s % 64)) != 0) {
            incomplete = true;
            break;
        }
        for s in slot..slot + cap_len.div_ceil(4) {
            claimed[s / 64] |= 1u64 << (s % 64);
        }
        if count < out.len() {
            out[count] = Capability { id, offset };
            count += 1;
        } else {
            incomplete = true; // output full: list continues
            break;
        }
        let next = ((header >> 8) & 0xFF) as u8;
        if next != 0 && (next % 4 != 0 || next < 0x40) {
            incomplete = true; // unaligned / in-header next pointer
            break;
        }
        offset = next;
    }
    if cap_ptr != 0 && cap_ptr < 0x40 {
        incomplete = true;
    }
    (count, incomplete)
}

// ---- virtio PCI transport (probe-level decode) ----

pub const VIRTIO_VENDOR: u16 = 0x1AF4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioKind {
    Network,
    Block,
    Console,
    Rng,
    Balloon,
    Scsi,
    NineP,
    Gpu,
    Input,
    Vsock,
    Fs,
    /// Modern device id (0x1040 + type) we do not name yet.
    Modern(u16),
    /// Transitional/legacy id we do not name yet.
    Legacy(u16),
}

impl VirtioKind {
    pub fn name(&self) -> &'static str {
        match self {
            VirtioKind::Network => "virtio-net",
            VirtioKind::Block => "virtio-blk",
            VirtioKind::Console => "virtio-console",
            VirtioKind::Rng => "virtio-rng",
            VirtioKind::Balloon => "virtio-balloon",
            VirtioKind::Scsi => "virtio-scsi",
            VirtioKind::NineP => "virtio-9p",
            VirtioKind::Gpu => "virtio-gpu",
            VirtioKind::Input => "virtio-input",
            VirtioKind::Vsock => "virtio-vsock",
            VirtioKind::Fs => "virtio-fs",
            VirtioKind::Modern(_) => "virtio-modern-unknown",
            VirtioKind::Legacy(_) => "virtio-legacy-unknown",
        }
    }
}

/// Classify a virtio PCI device. Modern (virtio 1.x) ids are
/// 0x1040 + virtio device type; transitional devices keep legacy
/// ids (0x1000 net, 0x1001 blk, ...) and may expose both the
/// legacy IO BAR and the modern capability structures.
pub fn virtio_kind(id: &PciId) -> Option<VirtioKind> {
    if id.vendor != VIRTIO_VENDOR {
        return None;
    }
    Some(match id.device {
        0x1000 => VirtioKind::Network,
        0x1001 => VirtioKind::Block,
        0x1002 => VirtioKind::Balloon,
        0x1003 => VirtioKind::Console,
        0x1004 => VirtioKind::Scsi,
        0x1005 => VirtioKind::Rng,
        0x1009 => VirtioKind::NineP,
        // Modern ids are 0x1040..=0x107F (virtio type < 64);
        // beyond that is not a virtio device we may name.
        d if (0x1040..=0x107F).contains(&d) => match d - 0x1040 {
            1 => VirtioKind::Network,
            2 => VirtioKind::Block,
            3 => VirtioKind::Console,
            4 => VirtioKind::Rng,
            5 => VirtioKind::Balloon,
            8 => VirtioKind::Scsi,
            9 => VirtioKind::NineP,
            16 => VirtioKind::Gpu,
            18 => VirtioKind::Input,
            19 => VirtioKind::Vsock,
            26 => VirtioKind::Fs,
            t => VirtioKind::Modern(t),
        },
        // Unknown legacy ids are not classified as virtio:
        // 0x1000..=0x103F is the transitional range, and only
        // the named ids above are known to be virtio at all.
        _ => return None,
    })
}

pub mod virtio_cfg {
    pub const COMMON: u8 = 1;
    pub const NOTIFY: u8 = 2;
    pub const ISR: u8 = 3;
    pub const DEVICE: u8 = 4;
    pub const PCI: u8 = 5;
}

/// A decoded virtio vendor-specific capability: where a config
/// structure lives (BAR + offset + length). This is the modern
/// transport's discovery mechanism; no fixed BAR layout is assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioCap {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    /// Only for NOTIFY caps (cap_len >= 20).
    pub notify_off_multiplier: u32,
}

/// Decode from the capability's config dwords:
/// [vndr|next|len|type, bar|pad, offset, length, multiplier?].
/// Returns `None` if it is not a virtio vendor cap or is truncated.
pub fn decode_virtio_cap(dwords: &[u32]) -> Option<VirtioCap> {
    if dwords.len() < 4 {
        return None;
    }
    let d0 = dwords[0];
    if (d0 & 0xFF) as u8 != cap_id::VENDOR_SPECIFIC {
        return None;
    }
    let cap_len = ((d0 >> 16) & 0xFF) as usize;
    if cap_len < 16 || cap_len > dwords.len() * 4 {
        return None; // truncated relative to its own claim
    }
    let cfg_type = (d0 >> 24) as u8;
    let bar = (dwords[1] & 0xFF) as u8;
    if bar > 5
        || dwords[3] == 0
        || cap_len % 4 != 0
        || !(virtio_cfg::COMMON..=virtio_cfg::PCI).contains(&cfg_type)
        || dwords[1] >> 8 != 0
    {
        return None;
    }
    // offset+length must not wrap the BAR window.
    dwords[2].checked_add(dwords[3])?;
    // Per-type minimum structure sizes and alignment: a COMMON
    // cap claiming 1 byte cannot hold the common-config fields
    // a probe reads, and unaligned structures fault/misread.
    let min_len = match cfg_type {
        virtio_cfg::COMMON => 0x16, // through config_generation
        virtio_cfg::NOTIFY => 4,    // at least the notify dword
        virtio_cfg::ISR => 1,
        virtio_cfg::DEVICE => 4,
        virtio_cfg::PCI => 4,
        _ => return None,
    };
    if dwords[3] < min_len {
        return None;
    }
    if cfg_type != virtio_cfg::ISR && dwords[2] % 4 != 0 {
        return None;
    }
    // Notify (multiplier dword) and pci-cfg (cap_data) caps
    // are 20-byte structures: a 16-byte claim truncates the
    // tail a consumer reads. Longer claims stay accepted --
    // cap_len is how a device pads/extends a capability, and
    // the trailing dwords are simply not this structure's.
    if matches!(cfg_type, virtio_cfg::NOTIFY | virtio_cfg::PCI) && cap_len < 20 {
        return None;
    }
    if cfg_type == virtio_cfg::NOTIFY {
        // Multiplier dword is mandatory and must be non-zero:
        // queue notify offsets are multiplier-scaled.
        if dwords.len() < 5 || dwords[4] == 0 {
            return None;
        }
    }
    Some(VirtioCap {
        cfg_type,
        bar,
        offset: dwords[2],
        length: dwords[3],
        // Only NOTIFY caps carry a multiplier; for other types
        // the fifth dword is whatever follows the structure.
        notify_off_multiplier: if cfg_type == virtio_cfg::NOTIFY
            && cap_len >= 20
            && dwords.len() >= 5
        {
            dwords[4]
        } else {
            0
        },
    })
}

/// Snapshot of the virtio common-config fields a probe reads.
/// Offsets (virtio 1.x §4.1.4.3): device_feature_select 0x00,
/// device_feature 0x04, msix_config 0x10, num_queues 0x12,
/// device_status 0x14, config_generation 0x15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioProbe {
    pub kind: VirtioKind,
    pub features_lo: u32,
    pub features_hi: u32,
    pub num_queues: u16,
    pub device_status: u8,
    pub config_generation: u8,
}

impl VirtioProbe {
    /// VIRTIO_F_VERSION_1 is feature bit 32.
    pub fn version1(&self) -> bool {
        self.features_hi & 1 != 0
    }
}

// ---- NVMe controller register decode (probe-level) ----

pub mod nvme_reg {
    pub const CAP: u64 = 0x00; // u64
    pub const VS: u64 = 0x08; // u32
    pub const CC: u64 = 0x14; // u32
    pub const CSTS: u64 = 0x1C; // u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCap {
    /// Maximum queue entries supported (0-based in hardware).
    pub mqes: u16,
    pub contiguous_queues_required: bool,
    /// Arbitration mechanism supported bitmask.
    pub ams: u8,
    /// Timeout (500 ms units) for CSTS.RDY transitions.
    pub timeout_500ms: u8,
    /// Doorbell stride exponent: stride = 4 << dstrd bytes.
    pub dstrd: u8,
    /// Command sets supported bitmask (bit 0 = NVM).
    pub css: u8,
    pub mps_min: u8,
    pub mps_max: u8,
}

pub fn parse_nvme_cap(cap: u64) -> NvmeCap {
    NvmeCap {
        mqes: (cap & 0xFFFF) as u16,
        contiguous_queues_required: cap & (1 << 16) != 0,
        ams: ((cap >> 17) & 0x3) as u8,
        timeout_500ms: ((cap >> 24) & 0xFF) as u8,
        dstrd: ((cap >> 32) & 0xF) as u8,
        css: ((cap >> 37) & 0xFF) as u8,
        mps_min: ((cap >> 48) & 0xF) as u8,
        mps_max: ((cap >> 52) & 0xF) as u8,
    }
}

impl NvmeCap {
    /// Maximum queue entries: MQES is 0-based in hardware, so
    /// the count is mqes + 1 (sizing a queue at mqes is the
    /// classic off-by-one).
    pub fn max_queue_entries(&self) -> u32 {
        self.mqes as u32 + 1
    }
    /// MPS fields are coherent only when max >= min.
    pub fn mps_coherent(&self) -> bool {
        self.mps_max >= self.mps_min
    }
    pub fn max_page_size(&self) -> u64 {
        4096u64 << (self.mps_max & 0xF)
    }
    pub fn doorbell_stride(&self) -> u64 {
        // Mask to the hardware field width: pub fields can be
        // hand-built with values that would overflow the shift.
        4u64 << (self.dstrd & 0xF)
    }
    /// Minimum memory page size the controller accepts.
    pub fn min_page_size(&self) -> u64 {
        4096u64 << (self.mps_min & 0xF)
    }
}

/// NVMe Controller Configuration register decode. The shell
/// reads CC during probe; decoding it in core keeps the
/// README/DRIVERS "CAP/VS/CC/CSTS decode" claim honest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeConfig {
    pub enabled: bool,
    /// I/O submission/completion queue entry sizes (2^n bytes).
    pub iosqes: u8,
    pub iocqes: u8,
    /// Memory page size exponent: page = 4096 << mps.
    pub mps: u8,
    /// Command set selected (0 = NVM).
    pub css: u8,
}

pub fn parse_nvme_cc(cc: u32) -> NvmeConfig {
    NvmeConfig {
        enabled: cc & 1 != 0,
        iosqes: ((cc >> 16) & 0xF) as u8,
        iocqes: ((cc >> 20) & 0xF) as u8,
        mps: ((cc >> 7) & 0xF) as u8,
        css: ((cc >> 4) & 0x7) as u8,
    }
}

impl NvmeVersion {
    /// Version 0.0.0 is an absent/garbage register, not a
    /// controller revision.
    pub fn is_present(&self) -> bool {
        self.major != 0 || self.minor != 0 || self.tertiary != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeVersion {
    pub major: u16,
    pub minor: u8,
    pub tertiary: u8,
}

pub fn parse_nvme_vs(vs: u32) -> NvmeVersion {
    NvmeVersion {
        major: (vs >> 16) as u16,
        minor: ((vs >> 8) & 0xFF) as u8,
        tertiary: (vs & 0xFF) as u8,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeStatus {
    pub ready: bool,
    pub fatal: bool,
    /// 0 = normal, 1 = shutdown in progress, 2 = complete;
    /// 3 is reserved (see `shutdown_reserved`).
    pub shutdown_status: u8,
}

impl NvmeStatus {
    pub fn shutdown_reserved(&self) -> bool {
        self.shutdown_status == 3
    }
}

pub fn parse_nvme_csts(csts: u32) -> NvmeStatus {
    NvmeStatus {
        ready: csts & 1 != 0,
        fatal: csts & (1 << 1) != 0,
        shutdown_status: ((csts >> 2) & 0x3) as u8,
    }
}

// ---- MSI / MSI-X capability decode + message encode ----
//
// Roadmap core model: capability layouts and the x86 LAPIC
// message address/data encoding, host-tested. NOT wired into
// the boot path: no device has MSI enabled by this prototype,
// and actual delivery needs QEMU/hardware evidence. Enabling
// MSI also needs the IOMMU/interrupt-remapping story first
// (a device that can write an arbitrary MSI address can write
// anywhere), so decode/encode is where this rung stops.

/// Decoded MSI capability (id 0x05) message-control fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiCap {
    pub enabled: bool,
    /// Vectors the function can request: 1, 2, 4, ..., 32.
    pub multiple_message_capable: u8,
    /// Vectors currently enabled (same encoding, <= capable).
    pub multiple_message_enable: u8,
    pub addr_64_capable: bool,
    pub per_vector_masking: bool,
}

/// Decode MSI message control (cap offset +2). Reserved
/// encodings (MMC/MME > 5, MME > MMC, reserved bits set) are
/// refused rather than interpreted.
pub fn decode_msi_control(ctrl: u16) -> Option<MsiCap> {
    if ctrl & 0xFE00 != 0 {
        return None; // reserved bits 15:9
    }
    let mmc = ((ctrl >> 1) & 0x7) as u8;
    let mme = ((ctrl >> 4) & 0x7) as u8;
    if mmc > 5 || mme > mmc {
        return None;
    }
    Some(MsiCap {
        enabled: ctrl & 1 != 0,
        multiple_message_capable: 1 << mmc,
        multiple_message_enable: 1 << mme,
        addr_64_capable: ctrl & (1 << 7) != 0,
        per_vector_masking: ctrl & (1 << 8) != 0,
    })
}

/// Message-control value to program for `vectors` (power of
/// two, 1..=32, not exceeding the capable count), preserving
/// the capable/64-bit/masking bits from the decoded cap.
pub fn msi_control_value(cap: &MsiCap, vectors: u8, enable: bool) -> Option<u16> {
    // A hand-built cap must satisfy the same encoding rules
    // decode_msi_control enforces, or the value produced here
    // would program a reserved MMC/MME encoding.
    let legal = |n: u8| n.is_power_of_two() && n <= 32;
    if !legal(cap.multiple_message_capable)
        || !legal(cap.multiple_message_enable)
        || cap.multiple_message_enable > cap.multiple_message_capable
        || !vectors.is_power_of_two()
        || vectors > cap.multiple_message_capable
    {
        return None;
    }
    let mme = vectors.trailing_zeros() as u16;
    let mmc = cap.multiple_message_capable.trailing_zeros() as u16;
    let mut ctrl = (mmc << 1) | (mme << 4);
    if cap.addr_64_capable {
        ctrl |= 1 << 7;
    }
    if cap.per_vector_masking {
        ctrl |= 1 << 8;
    }
    if enable {
        ctrl |= 1;
    }
    Some(ctrl)
}

/// Decoded MSI-X capability (id 0x11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiXCap {
    pub enabled: bool,
    pub function_mask: bool,
    /// Table entries: 1..=2048.
    pub table_size: u16,
    /// BAR indicator + offset of the message table.
    pub table_bir: u8,
    pub table_offset: u32,
    pub pba_bir: u8,
    pub pba_offset: u32,
}

/// Decode MSI-X from its three config dwords
/// [id|next|ctrl, table offset/BIR, PBA offset/BIR].
pub fn decode_msix_cap(dwords: &[u32]) -> Option<MsiXCap> {
    if dwords.len() < 3 || (dwords[0] & 0xFF) as u8 != cap_id::MSI_X {
        return None;
    }
    let ctrl = (dwords[0] >> 16) as u16;
    if ctrl & 0x3800 != 0 {
        return None; // reserved bits 13:11
    }
    let table_bir = (dwords[1] & 0x7) as u8;
    let pba_bir = (dwords[2] & 0x7) as u8;
    if table_bir > 5 || pba_bir > 5 {
        return None;
    }
    Some(MsiXCap {
        enabled: ctrl & (1 << 15) != 0,
        function_mask: ctrl & (1 << 14) != 0,
        table_size: (ctrl & 0x7FF) + 1,
        table_bir,
        table_offset: dwords[1] & !0x7,
        pba_bir,
        pba_offset: dwords[2] & !0x7,
    })
}

impl MsiXCap {
    /// Byte length of the message table (16 bytes per entry).
    pub fn table_bytes(&self) -> u64 {
        self.table_size as u64 * 16
    }
    /// Pending-bit array length: one bit per entry, 8-byte units.
    pub fn pba_bytes(&self) -> u64 {
        (self.table_size as u64).div_ceil(64) * 8
    }
    /// Table and PBA windows must lie inside their BARs and
    /// must not overlap each other when they share a BAR.
    /// `bars` is the device's BAR array (index = BIR).
    pub fn windows_valid(&self, bars: &[Option<BarInfo>; 6], bar_count: u8) -> bool {
        // Hand-built caps: table size is 1..=2048 entries and
        // both windows are qword-aligned (the BIR occupies the
        // offset's low three bits in the capability encoding).
        if self.table_size == 0
            || self.table_size > 2048
            || self.table_offset % 8 != 0
            || self.pba_offset % 8 != 0
        {
            return false;
        }
        let table_bar = match bars.get(self.table_bir as usize).copied().flatten() {
            Some(b) => b,
            None => return false,
        };
        if bar_window(
            &table_bar,
            bar_count,
            self.table_bir as usize,
            self.table_offset as u64,
            self.table_bytes(),
        )
        .is_none()
        {
            return false;
        }
        let pba_bar = match bars.get(self.pba_bir as usize).copied().flatten() {
            Some(b) => b,
            None => return false,
        };
        if bar_window(
            &pba_bar,
            bar_count,
            self.pba_bir as usize,
            self.pba_offset as u64,
            self.pba_bytes(),
        )
        .is_none()
        {
            return false;
        }
        if self.table_bir == self.pba_bir {
            let t = (self.table_offset as u64, self.table_bytes());
            let p = (self.pba_offset as u64, self.pba_bytes());
            if t.0 < p.0 + p.1 && p.0 < t.0 + t.1 {
                return false;
            }
        }
        true
    }
}

/// One MSI-X table entry (16 bytes in the BAR window).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiXEntry {
    pub address: u64,
    pub data: u32,
    pub masked: bool,
}

pub fn decode_msix_entry(dwords: &[u32]) -> Option<MsiXEntry> {
    if dwords.len() < 4 {
        return None;
    }
    // Vector control: only bit 0 (mask) is defined.
    if dwords[3] & !1 != 0 {
        return None;
    }
    let address = (dwords[0] as u64) | ((dwords[1] as u64) << 32);
    let masked = dwords[3] & 1 != 0;
    // An unmasked entry is armed: it must name the LAPIC MSI
    // window (0xFEE0_0000, physical destination id in bits
    // 19:12, redirection-hint/destination-mode clear) with
    // fixed-delivery data naming a real IRQ vector. Anything
    // else is a device write to arbitrary memory, a broadcast,
    // or delivery through an exception/syscall/reserved
    // handler. Only a masked placeholder may carry such values.
    if !masked {
        let dest = ((address >> 12) & 0xFF) as u8;
        if address & !0x000F_F000 != 0xFEE0_0000
            || dest == 0xFF
            || dwords[2] & !0xFF != 0
            || crate::apic::is_reserved_vector(dwords[2] as u8)
        {
            return None;
        }
    }
    Some(MsiXEntry {
        address,
        data: dwords[2],
        masked,
    })
}

/// x86 LAPIC MSI message address: 0xFEE0_0000 base, destination
/// APIC id in bits 19:12 (physical mode), redirection hint and
/// destination mode clear (fixed physical delivery). Ids above
/// 255 need x2APIC interrupt remapping, not truncation.
pub fn msi_message_address(dest_apic_id: u32) -> Option<u32> {
    // 0xFF is the broadcast/reserved xAPIC id, not a LAPIC.
    if dest_apic_id >= 0xFF {
        return None;
    }
    Some(0xFEE0_0000 | (dest_apic_id << 12))
}

/// x86 MSI message data: vector in bits 7:0, fixed delivery,
/// edge-triggered, asserted. Exception vectors are refused.
pub fn msi_message_data(vector: u8) -> Option<u16> {
    if crate::apic::is_reserved_vector(vector) {
        return None;
    }
    Some(vector as u16)
}

#[cfg(test)]
mod enum_tests {
    use super::*;

    /// Synthetic config space: 2 buses x 32 x 8 x 256 bytes,
    /// dword-addressed, absent = all-ones.
    type FakeFunc = (u8, u8, u8, [u32; 64]);

    struct FakeCfg {
        // (bus, device, function) -> 64 dwords
        funcs: [Option<FakeFunc>; 8],
        writes: usize,
    }

    impl FakeCfg {
        fn new() -> Self {
            FakeCfg {
                funcs: [None; 8],
                writes: 0,
            }
        }
        fn add(&mut self, bus: u8, dev: u8, func: u8, dwords: &[(u16, u32)]) {
            let slot = self.funcs.iter_mut().find(|s| s.is_none()).unwrap();
            let mut arr = [0u32; 64];
            for &(off, v) in dwords {
                arr[(off / 4) as usize] = v;
            }
            *slot = Some((bus, dev, func, arr));
        }
        fn find(&mut self, addr: PciAddress) -> Option<&mut [u32; 64]> {
            self.funcs.iter_mut().flatten().find_map(|(b, d, f, arr)| {
                if *b == addr.bus && *d == addr.device && *f == addr.function {
                    Some(arr)
                } else {
                    None
                }
            })
        }
    }

    impl ConfigSpace for FakeCfg {
        fn read32(&mut self, addr: PciAddress, offset: u16) -> u32 {
            match self.find(addr) {
                Some(arr) => arr[(offset / 4) as usize & 0x3F],
                None => 0xFFFF_FFFF,
            }
        }
        fn write32(&mut self, addr: PciAddress, offset: u16, value: u32) {
            self.writes += 1;
            if let Some(arr) = self.find(addr) {
                // Emulate BAR size-mask behaviour for the NVMe BAR:
                // writing all-ones to BAR0 reads back a 16 KiB mask.
                if addr.bus == 1 && addr.device == 0 && offset == 0x10 && value == 0xFFFF_FFFF {
                    arr[4] = 0xFFFF_C00C;
                    return;
                }
                if addr.bus == 1 && addr.device == 0 && offset == 0x14 && value == 0xFFFF_FFFF {
                    arr[5] = 0xFFFF_FFFF;
                    return;
                }
                arr[(offset / 4) as usize & 0x3F] = value;
            }
        }
    }

    fn fake_topology() -> FakeCfg {
        let mut cfg = FakeCfg::new();
        // Host bridge 00:00.0 (class 06/00), no BARs.
        cfg.add(
            0,
            0,
            0,
            &[
                (0x00, 0x29C0_8086),
                (0x08, 0x0600_0002),
                (0x0C, 0x0000_0000),
            ],
        );
        // PCI-PCI bridge 00:01.0 -> secondary bus 1, multi-function
        // header bit set on a second device below instead.
        cfg.add(
            0,
            1,
            0,
            &[
                (0x00, 0x244E_8086),
                (0x08, 0x0604_0000),
                (0x0C, 0x0001_0000), // header type 1
                (0x18, 0x0002_0100), // primary 0, secondary 1, subordinate 2
            ],
        );
        // NVMe on bus 1: 01:00.0, 64-bit BAR0 16 KiB, cap list at
        // 0x40 (MSI-X -> vendor), command = MEM|BUS_MASTER.
        cfg.add(
            1,
            0,
            0,
            &[
                (0x00, 0x5845_1B36), // QEMU NVMe-ish vendor/device
                (0x04, 0x0010_0006), // status cap-list | command
                (0x08, 0x0108_0200),
                (0x0C, 0x0000_0000),
                (0x10, 0xFEB0_000C),
                (0x14, 0x0000_0000),
                (0x2C, 0x0001_1B36),
                (0x34, 0x40),
                (0x3C, 0x0000_010B), // pin 1, line 11
                (0x40, 0x0000_5011), // MSI-X, next 0x50
                (0x50, 0x0004_0009), // vendor len 4, next 0
            ],
        );
        // Virtio-net transitional 00:03.0 multi-function, func 1 is
        // virtio-blk modern.
        cfg.add(
            0,
            3,
            0,
            &[
                (0x00, 0x1000_1AF4),
                (0x08, 0x0200_0000),
                (0x0C, 0x0080_0000), // multi-function, type 0
                (0x10, 0x0000_C001), // legacy IO BAR
            ],
        );
        cfg.add(
            0,
            3,
            1,
            &[
                (0x00, 0x1042_1AF4),
                (0x08, 0x0100_0000),
                (0x0C, 0x0000_0000),
            ],
        );
        cfg
    }

    #[test]
    fn cf8_and_ecam_encodings() {
        let a = PciAddress::new(0, 1, 0x1F, 7);
        assert_eq!(
            a.cf8_value(0x10),
            Some(0x8000_0000 | (1 << 16) | (0x1F << 11) | (7 << 8) | 0x10)
        );
        assert_eq!(
            a.ecam_offset(0x40),
            Some((1 << 20) | (0x1F << 15) | (7 << 12) | 0x40)
        );
        // Aliasing inputs are refused, not masked.
        assert_eq!(PciAddress::new(1, 0, 32, 0).cf8_value(0x100), None);
        assert_eq!(PciAddress::new(0, 0, 0, 8).ecam_offset(0), None);
        assert_eq!(a.cf8_value(0x11), None);
    }

    #[test]
    fn enumerates_bridges_multifunction_and_sizes_bars() {
        let mut cfg = fake_topology();
        let mut out = [PciDevice::EMPTY; 16];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert_eq!(stats.devices, 5);
        assert_eq!(stats.bridges, 1);
        assert_eq!(stats.buses_scanned, 2);
        let nvme = out[..5].iter().find(|d| d.id.is_nvme()).unwrap();
        assert_eq!(nvme.address, PciAddress::new(0, 1, 0, 0));
        let (idx, bar) = nvme.first_memory_bar().unwrap();
        assert_eq!(idx, 0);
        assert_eq!(bar.base, 0xFEB0_0000);
        assert_eq!(bar.size, 0x4000);
        assert_eq!(nvme.interrupt_pin, 1);
        assert_eq!(nvme.cap_ptr, 0x40);
        // BAR restored after sizing, command decode restored.
        assert_eq!(cfg.read32(nvme.address, 0x10), 0xFEB0_000C);
        assert_eq!(cfg.read32(nvme.address, 0x04) & 0xFFFF, 0x0006);
        // Both functions of the multi-function device found.
        assert!(out[..5].iter().any(|d| d.address.function == 1));
    }

    #[test]
    fn enumeration_truncation_is_counted() {
        let mut cfg = fake_topology();
        let mut out = [PciDevice::EMPTY; 2];
        let stats = enumerate(&mut cfg, 0, 0, false, &mut out);
        assert_eq!(stats.devices, 2);
        assert_eq!(stats.truncated, 3);
    }

    #[test]
    fn capability_walk_and_cycle_safety() {
        let mut cfg = fake_topology();
        let addr = PciAddress::new(0, 1, 0, 0);
        let mut caps = [Capability { id: 0, offset: 0 }; 8];
        let (n, incomplete) = walk_capabilities(&mut cfg, addr, 0x40, &mut caps);
        assert_eq!((n, incomplete), (2, false));
        assert_eq!(caps[0].id, cap_id::MSI_X);
        assert_eq!(caps[1].id, cap_id::VENDOR_SPECIFIC);
        // Make a cycle: vendor cap points back to 0x40.
        cfg.write32(addr, 0x50, 0x0004_4009);
        let (n, incomplete) = walk_capabilities(&mut cfg, addr, 0x40, &mut caps);
        assert_eq!((n, incomplete), (2, true)); // cycle: terminates, flagged
    }

    #[test]
    fn virtio_classification_and_cap_decode() {
        let net = PciId::from_config_dwords(0x1000_1AF4, 0x0200_0000).unwrap();
        assert_eq!(virtio_kind(&net), Some(VirtioKind::Network));
        let blk = PciId::from_config_dwords(0x1042_1AF4, 0).unwrap();
        assert_eq!(virtio_kind(&blk), Some(VirtioKind::Block));
        let intel = PciId::from_config_dwords(0x100E_8086, 0).unwrap();
        assert_eq!(virtio_kind(&intel), None);

        // Common cfg cap: len 16, type 1, BAR 4, offset 0, len 0x1000.
        let cap = decode_virtio_cap(&[0x0110_0009, 0x0000_0004, 0, 0x1000]).unwrap();
        assert_eq!(cap.cfg_type, virtio_cfg::COMMON);
        assert_eq!(cap.bar, 4);
        assert_eq!(cap.length, 0x1000);
        // Notify cap with multiplier.
        let cap = decode_virtio_cap(&[0x0214_0009, 4, 0x3000, 0x1000, 4]).unwrap();
        assert_eq!(cap.notify_off_multiplier, 4);
        // Not a vendor cap / truncated.
        assert_eq!(decode_virtio_cap(&[0x0110_0011, 4, 0, 0x1000]), None);
        assert_eq!(decode_virtio_cap(&[0x0110_0009, 4]), None);
    }

    #[test]
    fn nvme_register_decode() {
        // QEMU-like CAP: MQES 2047, CQR, TO 0x1E, DSTRD 0, CSS NVM.
        let cap_raw = 2047u64 | (1 << 16) | (0x1Eu64 << 24) | (1u64 << 37);
        let cap = parse_nvme_cap(cap_raw);
        assert_eq!(cap.mqes, 2047);
        assert!(cap.contiguous_queues_required);
        assert_eq!(cap.doorbell_stride(), 4);
        assert_eq!(cap.min_page_size(), 4096);
        let vs = parse_nvme_vs(0x0001_0400); // NVMe 1.4.0
        assert_eq!((vs.major, vs.minor), (1, 4));
        let st = parse_nvme_csts(0b001);
        assert!(st.ready && !st.fatal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_id_and_absent_device() {
        // Intel e1000-ish: vendor 0x8086 device 0x100E, class 02/00.
        let id = PciId::from_config_dwords(0x100E_8086, 0x0200_0000).unwrap();
        assert_eq!((id.vendor, id.device), (0x8086, 0x100E));
        assert_eq!(id.class_name(), "ethernet");
        assert!(PciId::from_config_dwords(0xFFFF_FFFF, 0).is_none());
    }

    #[test]
    fn nvme_and_xhci_detection() {
        let nvme = PciId::from_config_dwords(0xA804_144D, 0x0108_0200).unwrap();
        assert!(nvme.is_nvme());
        let xhci = PciId::from_config_dwords(0x1E31_8086, 0x0C03_3000).unwrap();
        assert!(xhci.is_xhci());
    }

    #[test]
    fn bar_decoding() {
        assert_eq!(decode_bar(0), None);
        let mem64 = decode_bar(0xFEB0_000C).unwrap(); // 64-bit, prefetchable
        assert_eq!(mem64.kind, BarKind::Memory64);
        assert!(mem64.prefetchable);
        assert_eq!(mem64.combine64(0x0000_0001), 0x1_FEB0_0000);
        let io = decode_bar(0x0000_C001).unwrap();
        assert_eq!(io.kind, BarKind::Io);
        assert_eq!(io.base, 0xC000);
        // Reserved memory type encoding (01) is rejected.
        assert_eq!(decode_bar(0xFEB0_0002), None);
    }

    #[test]
    fn bar_size_probe_arithmetic() {
        // 16 KiB MMIO BAR: readback mask has low 14 bits clear.
        assert_eq!(
            bar_size_from_probe_mask(BarKind::Memory64, 0xFFFF_C00C),
            0x4000
        );
        // 256-byte IO BAR.
        assert_eq!(bar_size_from_probe_mask(BarKind::Io, 0xFFFF_FF01), 0x100);
        assert_eq!(bar_size_from_probe_mask(BarKind::Memory32, 0), 0);
    }

    #[test]
    fn match_scoring_prefers_exact() {
        let id = PciId::from_config_dwords(0x100E_8086, 0x0200_0000).unwrap();
        let exact = MatchRule::exact(0x8086, 0x100E).score(&id).unwrap();
        let class = MatchRule::class(0x02, 0x00, 0xFF).score(&id).unwrap();
        assert!(exact > class);
        assert_eq!(MatchRule::exact(0x8086, 0x9999).score(&id), None);
        assert_eq!(MatchRule::class(0x01, 0xFF, 0xFF).score(&id), None);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn match_rule_specific_fields_not_ignored_under_wildcards() {
        let id = PciId::from_config_dwords(0x100E_8086, 0x0200_0000).unwrap();
        // Vendor wildcard but device specific: must not match others.
        let r = MatchRule {
            vendor: 0xFFFF,
            device: 0x9999,
            class: 0xFF,
            subclass: 0xFF,
            prog_if: 0xFF,
        };
        assert_eq!(r.score(&id), None);
        // Class wildcard but subclass specific.
        let r = MatchRule {
            vendor: 0xFFFF,
            device: 0xFFFF,
            class: 0xFF,
            subclass: 0x06,
            prog_if: 0xFF,
        };
        assert_eq!(r.score(&id), None);
        let r = MatchRule {
            vendor: 0xFFFF,
            device: 0xFFFF,
            class: 0x02,
            subclass: 0xFF,
            prog_if: 0x30,
        };
        assert_eq!(r.score(&id), None);
    }
    #[test]
    fn virtio_cap_hostile_fields_rejected() {
        // bar 9, length wrapping offset
        assert_eq!(decode_virtio_cap(&[0x0110_0009, 9, 0, 0x1000]), None);
        assert_eq!(
            decode_virtio_cap(&[0x0110_0009, 4, 0xFFFF_F000, 0x2000]),
            None
        );
        assert_eq!(decode_virtio_cap(&[0x0110_0009, 4, 0, 0]), None);
        // cap_len claims 0x40 bytes but only 16 supplied
        assert_eq!(decode_virtio_cap(&[0x0140_0009, 4, 0, 0x1000]), None);
        // notify cap without multiplier dword
        assert_eq!(decode_virtio_cap(&[0x0210_0009, 4, 0, 0x1000]), None);
    }
    #[test]
    fn nvme_shift_fields_masked_in_methods() {
        let cap = NvmeCap {
            mqes: 0,
            contiguous_queues_required: false,
            ams: 0,
            timeout_500ms: 0,
            dstrd: 255,
            css: 0,
            mps_min: 255,
            mps_max: 0,
        };
        assert_eq!(cap.doorbell_stride(), 4u64 << 15);
        assert_eq!(cap.min_page_size(), 4096u64 << 15);
    }
    struct Cfg;
    impl ConfigSpace for Cfg {
        fn read32(&mut self, a: PciAddress, offset: u16) -> u32 {
            if a.device != 0 {
                return 0xFFFF_FFFF;
            }
            match offset {
                0x00 => 0x0001_8086,
                0x08 => 0x0604_0000,
                0x0C => 0x0001_0000, // bridge, header type 1 (2 BARs)
                0x10 => 0,           // BAR0 unimplemented
                0x14 => 0xFEB0_000C, // BAR1 claims 64-bit: no BAR2 exists
                0x18 => 0,           // secondary bus 0
                _ => 0,
            }
        }
        fn write32(&mut self, _a: PciAddress, _o: u16, _v: u32) {}
    }
    #[test]
    fn bridge_last_bar_64bit_not_sized_as_32() {
        let mut cfg = Cfg;
        let mut out = [PciDevice::EMPTY; 4];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert_eq!(stats.devices, 1);
        assert_eq!(out[0].bars[1], None);
    }
    struct CapCfg;
    impl ConfigSpace for CapCfg {
        fn read32(&mut self, _a: PciAddress, _o: u16) -> u32 {
            0
        }
        fn write32(&mut self, _a: PciAddress, _o: u16, _v: u32) {}
    }
    #[test]
    fn capability_id_zero_terminates() {
        let mut cfg = CapCfg;
        let mut caps = [Capability { id: 0, offset: 0 }; 4];
        assert_eq!(
            walk_capabilities(&mut cfg, PciAddress::new(0, 0, 0, 0), 0x40, &mut caps),
            (0, true) // id 0 mid-list is broken, not empty
        );
        // Aliased address (device 32) walks nothing.
        assert_eq!(
            walk_capabilities(&mut cfg, PciAddress::new(0, 0, 32, 0), 0x40, &mut caps),
            (0, true)
        );
    }
    #[test]
    fn wildcard_rule_and_forged_bars_match_nothing() {
        let id = PciId::from_config_dwords(0x100E_8086, 0x0200_0000).unwrap();
        assert_eq!(MatchRule::class(0xFF, 0xFF, 0xFF).score(&id), None);
        let absent = PciId {
            vendor: 0xFFFF,
            ..id
        };
        assert_eq!(MatchRule::exact(0xFFFF, 0x100E).score(&absent), None);
        // Non-contiguous BAR mask invents no size.
        assert_eq!(bar_size_from_probe_mask(BarKind::Memory32, 0xFFF0_F00C), 0);
        // combine64 on a 32-bit BAR invents no high bits.
        let bar = decode_bar(0xFEB0_0000).unwrap();
        assert_eq!(bar.combine64(0xFFFF_FFFF), 0xFEB0_0000);
        // Forged device: BAR past bar_count / misaligned base.
        let mut dev = PciDevice::EMPTY;
        dev.bar_count = 1;
        dev.bars[1] = Some(BarInfo {
            kind: BarKind::Memory64,
            base: 0xFEB0_0000,
            size: 0x4000,
            prefetchable: false,
        });
        assert_eq!(dev.first_memory_bar(), None);
        dev.bar_count = 6;
        dev.bars[0] = Some(BarInfo {
            kind: BarKind::Memory32,
            base: 0xFEB0_0001,
            size: 0x4000,
            prefetchable: false,
        });
        assert_eq!(dev.first_memory_bar().unwrap().0, 1);
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    #[test]
    fn vendor_zero_is_absent_and_w1c_status_never_written_back() {
        assert_eq!(PciId::from_config_dwords(0x0001_0000, 0), None);
        // ensure-memory-decode value: MEMORY set, BUS_MASTER cleared,
        // status half zero (W1C bits must not be written back).
        let v = command::enable_memory_decode_value(0xFFFF_0006);
        assert_eq!(v, command::MEMORY_SPACE as u32);
        let v = command::enable_memory_decode_value(0x8000_0401);
        assert_eq!(v & 0xFFFF_0000, 0);
        assert_eq!(v as u16 & command::MEMORY_SPACE, command::MEMORY_SPACE);
        assert_eq!(v as u16 & command::BUS_MASTER, 0);
        assert_eq!(v as u16 & command::IO_SPACE, command::IO_SPACE);
    }
    #[test]
    fn bar_window_requires_sized_memory_bar() {
        let io = BarInfo {
            kind: BarKind::Io,
            base: 0xC000,
            size: 0x100,
            prefetchable: false,
        };
        assert_eq!(bar_window(&io, 6, 0, 0, 0x16), None);
        let unsized_bar = BarInfo {
            kind: BarKind::Memory64,
            base: 0xFEB0_0000,
            size: 0,
            prefetchable: false,
        };
        assert_eq!(bar_window(&unsized_bar, 6, 0, 0, 0x16), None);
        let wrap = BarInfo {
            kind: BarKind::Memory64,
            base: u64::MAX - 0xFFF,
            size: 0x1000,
            prefetchable: false,
        };
        assert_eq!(bar_window(&wrap, 6, 0, 0, 0x16), None);
        let ok = BarInfo {
            kind: BarKind::Memory64,
            base: 0xFEB0_0000,
            size: 0x4000,
            prefetchable: false,
        };
        assert_eq!(bar_window(&ok, 6, 0, 0x100, 0x16), Some(0xFEB0_0100));
        assert_eq!(bar_window(&ok, 6, 0, 0x3FF0, 0x16), None);
        assert_eq!(bar_window(&ok, 1, 4, 0, 0x16), None);
        // first_memory_bar must not hand out an unsized BAR either.
        let mut dev = PciDevice::EMPTY;
        dev.bar_count = 6;
        dev.bars[0] = Some(unsized_bar);
        assert_eq!(dev.first_memory_bar(), None);
    }
    struct RecCfg {
        writes: [(u16, u32); 8],
        n: usize,
    }
    impl ConfigSpace for RecCfg {
        fn read32(&mut self, a: PciAddress, offset: u16) -> u32 {
            if a.device != 0 {
                return 0xFFFF_FFFF;
            }
            match offset {
                0x00 => 0x0001_8086,
                0x04 => 0x0010_0006, // status cap bit | MEM|BUS_MASTER
                0x08 => 0x0108_0200,
                0x10 => 0xFEB0_000C,
                _ => 0,
            }
        }
        fn write32(&mut self, _a: PciAddress, offset: u16, value: u32) {
            if self.n < self.writes.len() {
                self.writes[self.n] = (offset, value);
                self.n += 1;
            }
        }
    }
    #[test]
    fn bar_sizing_clears_bus_master_and_status() {
        let mut cfg = RecCfg {
            writes: [(0, 0); 8],
            n: 0,
        };
        let mut out = [PciDevice::EMPTY; 4];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert_eq!(stats.devices, 1);
        // First write is the command clear: decode AND bus-master
        // off, status half zero. Last restores the original command.
        assert_eq!(cfg.writes[0], (0x04, 0));
        assert_eq!(cfg.writes[cfg.n - 1], (0x04, 0x0006));
    }
}

#[cfg(test)]
mod msi_and_audit_tests {
    use super::*;

    #[test]
    fn msi_control_decode_and_program() {
        // Enabled, MMC=4 vectors (2), MME=2 (1), 64-bit, masking.
        let ctrl = 1 | (2 << 1) | (1 << 4) | (1 << 7) | (1 << 8);
        let cap = decode_msi_control(ctrl).unwrap();
        assert_eq!(cap.multiple_message_capable, 4);
        assert_eq!(cap.multiple_message_enable, 2);
        assert!(cap.addr_64_capable && cap.per_vector_masking);
        assert_eq!(msi_control_value(&cap, 4, true), Some(0x1A5)); // MME=2
        assert_eq!(msi_control_value(&cap, 8, true), None); // exceeds capable
        assert_eq!(msi_control_value(&cap, 3, true), None); // not power of two
        assert_eq!(decode_msi_control(6 << 1), None); // MMC reserved
        assert_eq!(decode_msi_control((1 << 1) | (2 << 4)), None); // MME > MMC
        assert_eq!(decode_msi_control(1 << 9), None); // reserved bit
        assert_eq!(msi_message_address(3), Some(0xFEE0_3000));
        assert_eq!(msi_message_address(256), None);
        assert_eq!(msi_message_data(0x40), Some(0x40));
        assert_eq!(msi_message_data(14), None); // exception vector
    }

    #[test]
    fn msix_decode_and_window_validation() {
        // 8 entries, table BAR2 offset 0x3000, PBA BAR2 0x2000.
        let dwords = [0x0007_0011u32, 0x0000_3002, 0x0000_2002];
        let cap = decode_msix_cap(&dwords).unwrap();
        assert_eq!(cap.table_size, 8);
        assert_eq!(cap.table_bytes(), 128);
        assert_eq!(cap.pba_bytes(), 8);
        let mut bars = [None; 6];
        bars[2] = Some(BarInfo {
            kind: BarKind::Memory64,
            base: 0xFEB0_0000,
            size: 0x4000,
            prefetchable: false,
        });
        assert!(cap.windows_valid(&bars, 6));
        // PBA overlapping the table in the same BAR: invalid.
        let bad = decode_msix_cap(&[0x0007_0011, 0x0000_3002, 0x0000_3002]).unwrap();
        assert!(!bad.windows_valid(&bars, 6));
        // Table running past the BAR end: invalid.
        let bad = decode_msix_cap(&[0x07FF_0011, 0x0000_3002, 0x0000_2002]).unwrap();
        assert!(!bad.windows_valid(&bars, 6));
        assert_eq!(decode_msix_cap(&[0x0007_0011, 6, 0]), None); // BIR 6
        let entry = decode_msix_entry(&[0xFEE0_3000, 0, 0x40, 1]).unwrap();
        assert!(entry.masked && entry.data == 0x40);
        assert_eq!(decode_msix_entry(&[0, 0, 0, 2]), None); // reserved ctrl bit
    }

    #[test]
    fn virtio_and_nvme_bounds() {
        let id = |device: u16| PciId {
            vendor: VIRTIO_VENDOR,
            device,
            class: 0,
            subclass: 0,
            prog_if: 0,
            revision: 0,
        };
        assert_eq!(virtio_kind(&id(0xFFFF)), None);
        assert_eq!(virtio_kind(&id(0x0001)), None);
        assert_eq!(virtio_kind(&id(0x1040)), Some(VirtioKind::Modern(0)));
        // COMMON cap claiming a 1-byte structure; NOTIFY with a
        // zero multiplier; unaligned common offset.
        assert_eq!(decode_virtio_cap(&[0x0110_0009, 4, 0, 1]), None);
        assert_eq!(
            decode_virtio_cap(&[0x0214_0009, 4, 0x1000, 0x1000, 0]),
            None
        );
        assert_eq!(decode_virtio_cap(&[0x0110_0009, 4, 1, 0x1000]), None);
        let cap = parse_nvme_cap(2047 | (1 << 48) | (2 << 52));
        assert_eq!(cap.max_queue_entries(), 2048);
        assert!(cap.mps_coherent());
        assert_eq!(cap.max_page_size(), 16384);
        let cc = parse_nvme_cc(1 | (6 << 16) | (6 << 20) | (1 << 7));
        assert!(cc.enabled && cc.iosqes == 6 && cc.mps == 1 && cc.css == 0);
        assert!(parse_nvme_csts(3 << 2).shutdown_reserved());
        assert!(!parse_nvme_vs(0).is_present());
    }

    #[test]
    fn match_rule_shape_validation() {
        let id = PciId::from_config_dwords(0x100E_8086, 0x0200_0000).unwrap();
        // Device-only rule matches nothing under any vendor.
        let device_only = MatchRule {
            vendor: 0xFFFF,
            device: 0x100E,
            class: 0xFF,
            subclass: 0xFF,
            prog_if: 0xFF,
        };
        assert!(!device_only.is_valid());
        assert_eq!(device_only.score(&id), None);
        assert!(!MatchRule::exact(0, 0x100E).is_valid());
        assert!(MatchRule::exact(0x8086, 0x100E).is_valid());
    }
}

#[cfg(test)]
mod enum_audit_tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Cfg {
        map: BTreeMap<(u8, u8, u8, u16), u32>,
    }
    impl Cfg {
        fn add(&mut self, bus: u8, dev: u8, func: u8, regs: &[(u16, u32)]) {
            for (off, val) in regs {
                self.map.insert((bus, dev, func, *off), *val);
            }
        }
    }
    impl ConfigSpace for Cfg {
        fn read32(&mut self, addr: PciAddress, offset: u16) -> u32 {
            // BAR size probes: all-ones write reads back mask.
            *self
                .map
                .get(&(addr.bus, addr.device, addr.function, offset))
                .unwrap_or(&0xFFFF_FFFF)
        }
        fn write32(&mut self, addr: PciAddress, offset: u16, value: u32) {
            if value == 0xFFFF_FFFF && (0x10..0x28).contains(&offset) {
                // 16 KiB memory BAR mask / IO mask by current type bits.
                let cur = self.read32(addr, offset);
                let mask = if cur & 1 != 0 {
                    0xFFFF_C001
                } else {
                    0xFFFF_C000
                };
                self.map
                    .insert((addr.bus, addr.device, addr.function, offset), mask);
                return;
            }
            self.map
                .insert((addr.bus, addr.device, addr.function, offset), value);
        }
    }

    fn bridge(cfg: &mut Cfg, bus: u8, dev: u8, secondary: u8, subordinate: u8) {
        cfg.add(
            bus,
            dev,
            0,
            &[
                (0x00, 0x244E_8086),
                (0x08, 0x0604_0000),
                (0x0C, 0x0001_0000),
                (
                    0x18,
                    (bus as u32) | ((secondary as u32) << 8) | ((subordinate as u32) << 16),
                ),
            ],
        );
    }

    #[test]
    fn dropped_subtrees_are_counted() {
        let mut cfg = Cfg::default();
        // Two bridges both claiming secondary bus 5: the second
        // subtree is dropped and counted, not silently omitted.
        bridge(&mut cfg, 0, 1, 5, 5);
        bridge(&mut cfg, 0, 2, 5, 5);
        // Bridge with secondary > subordinate: invalid window.
        bridge(&mut cfg, 0, 3, 9, 7);
        cfg.add(5, 0, 0, &[(0x00, 0x100E_8086), (0x08, 0x0200_0000)]);
        let mut out = [PciDevice::EMPTY; 16];
        let stats = enumerate(&mut cfg, 0, 0, false, &mut out);
        assert_eq!(stats.devices, 4);
        assert_eq!(stats.buses_dropped, 2);
        assert_eq!(out[1].subordinate_bus, 0); // bus-5 NIC, scanned via bridge 1
    }

    #[test]
    fn proof20_bridge_secondary_below_parent_window_dropped() {
        // Root bridge claims buses 5..=10; the bridge on bus 5
        // claims secondary 3, below/outside that window. No
        // bridge routes config cycles to bus 3 from here, so
        // its endpoint must not be inventoried (and bus 3 must
        // not be poisoned in `visited`).
        let mut cfg = Cfg::default();
        bridge(&mut cfg, 0, 1, 5, 10);
        bridge(&mut cfg, 5, 1, 3, 4);
        cfg.add(3, 0, 0, &[(0x00, 0x100E_8086), (0x08, 0x0200_0000)]);
        let mut out = [PciDevice::EMPTY; 16];
        let stats = enumerate(&mut cfg, 0, 0, false, &mut out);
        assert_eq!(stats.buses_scanned, 2, "buses 0 and 5 only");
        assert!(stats.buses_dropped >= 1);
        assert!(out[..stats.devices].iter().all(|d| d.address.bus != 3));
    }

    #[test]
    fn header_anomalies_and_fn0_absent() {
        let mut cfg = Cfg::default();
        // Unknown header type 0x7F, pin 255, cap_ptr in header.
        cfg.add(
            0,
            1,
            0,
            &[
                (0x00, 0x100E_8086),
                (0x04, 0x0010_0000),
                (0x08, 0x0200_0000),
                (0x0C, 0x007F_0000),
                (0x34, 0x20),
                (0x3C, 0x0000_FF00),
            ],
        );
        // Function 0 absent, function 2 present: still found.
        cfg.add(0, 4, 2, &[(0x00, 0x100E_8086), (0x08, 0x0200_0000)]);
        let mut out = [PciDevice::EMPTY; 16];
        let stats = enumerate(&mut cfg, 0, 0, false, &mut out);
        assert_eq!(stats.devices, 2);
        assert!(stats.header_anomalies >= 1);
        assert_eq!(out[0].bar_count, 0);
        assert_eq!(out[0].cap_ptr, 0);
        assert_eq!(out[1].address.function, 2);
    }

    #[test]
    fn bar_overlap_and_misalignment() {
        let mut cfg = Cfg::default();
        // Two devices, same 16 KiB BAR window; third misaligned
        // for its probed size (base 0xFEB0_1000, size 0x4000).
        for (dev, base) in [(1u8, 0xFEB0_0000u32), (2, 0xFEB0_0000), (3, 0xFEB0_1000)] {
            cfg.add(
                0,
                dev,
                0,
                &[
                    (0x00, 0x100E_8086),
                    (0x04, 0x0000_0006),
                    (0x08, 0x0200_0000),
                    (0x0C, 0x0000_0000),
                    (0x10, base),
                ],
            );
        }
        let mut out = [PciDevice::EMPTY; 16];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert_eq!(stats.bar_overlaps, 1);
        assert_eq!(out[2].bars[0].unwrap().size, 0); // misaligned: untrusted
        assert!(!out[2].bars[0].unwrap().is_usable());
        assert!(out[0].bars[0].unwrap().is_usable());
    }

    #[test]
    fn bar_overlap_count_exact_past_old_quadratic_cap() {
        // Every function on three buses present, all claiming the
        // same BAR window: 768 stored devices. The overlap pass
        // must not run quadratically over an unbounded inventory;
        // it caps and says so instead of silently claiming a
        // complete count.
        struct AllCfg {
            bar: std::collections::BTreeMap<(u8, u8, u8), u32>,
        }
        impl ConfigSpace for AllCfg {
            fn read32(&mut self, addr: PciAddress, offset: u16) -> u32 {
                let bridge = addr.device == 0 && addr.function == 0 && addr.bus < 2;
                match offset {
                    0x00 => 0x100E_8086,
                    0x04 => 0x0000_0006,
                    0x08 => {
                        if bridge {
                            0x0604_0000
                        } else {
                            0x0200_0000
                        }
                    }
                    // Multi-function bit + header type.
                    0x0C => {
                        if bridge {
                            0x0081_0000
                        } else {
                            0x0080_0000
                        }
                    }
                    0x10 => *self
                        .bar
                        .get(&(addr.bus, addr.device, addr.function))
                        .unwrap_or(&0xFEB0_0000),
                    0x18 if bridge => {
                        (addr.bus as u32) | (((addr.bus + 1) as u32) << 8) | (2u32 << 16)
                    }
                    _ => 0,
                }
            }
            fn write32(&mut self, addr: PciAddress, offset: u16, value: u32) {
                if offset == 0x10 {
                    let v = if value == 0xFFFF_FFFF {
                        0xFFFF_C000 // 16 KiB BAR mask
                    } else {
                        value
                    };
                    self.bar.insert((addr.bus, addr.device, addr.function), v);
                }
            }
        }
        let mut cfg = AllCfg {
            bar: std::collections::BTreeMap::new(),
        };
        let mut out = std::vec![PciDevice::EMPTY; 1024];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert!(stats.devices > 512, "devices={}", stats.devices);
        // Sort/sweep counting is exact past the old 512-device
        // quadratic cap: every stored device claims the same
        // window, so every pair overlaps and nothing is
        // incomplete.
        assert!(!stats.bar_overlaps_incomplete);
        assert_eq!(stats.bar_overlaps, stats.devices * (stats.devices - 1) / 2);
        // Scratch too small for the inventory: prefix count
        // only, flagged incomplete, never presented exact.
        let mut tiny = [BarInterval::EMPTY; 10];
        let stats = enumerate_with_scratch(&mut cfg, 0, 0, true, &mut out, &mut tiny);
        assert!(stats.bar_overlaps_incomplete);
        assert_eq!(stats.bar_overlaps, 10 * 9 / 2);
    }

    #[test]
    fn capability_truncation_flagged() {
        let mut cfg = Cfg::default();
        // Vendor cap len 0x40 at 0x40, next cap inside it at 0x44.
        cfg.add(
            0,
            0,
            0,
            &[
                (0x00, 0x100E_8086),
                (0x40, 0x0040_4409),
                (0x44, 0x0000_0011),
            ],
        );
        let mut caps = [Capability { id: 0, offset: 0 }; 8];
        let (n, incomplete) =
            walk_capabilities(&mut cfg, PciAddress::new(0, 0, 0, 0), 0x40, &mut caps);
        assert_eq!((n, incomplete), (1, true));
        // Output-full is truncation, not a complete list.
        let mut cfg = Cfg::default();
        cfg.add(
            0,
            0,
            0,
            &[
                (0x00, 0x100E_8086),
                (0x40, 0x0000_4405),
                (0x44, 0x0000_4811),
                (0x48, 0x0000_0010),
            ],
        );
        let mut one = [Capability { id: 0, offset: 0 }; 1];
        let (n, incomplete) =
            walk_capabilities(&mut cfg, PciAddress::new(0, 0, 0, 0), 0x40, &mut one);
        assert_eq!((n, incomplete), (1, true));
    }
}

#[cfg(test)]
mod proof_kc_tests {
    use super::*;

    struct Cfg([u32; 64]);
    impl ConfigSpace for Cfg {
        fn read32(&mut self, _addr: PciAddress, offset: u16) -> u32 {
            self.0[(offset / 4) as usize & 0x3F]
        }
        fn write32(&mut self, _addr: PciAddress, _offset: u16, _value: u32) {}
    }

    #[test]
    fn hand_built_msi_caps_cannot_encode_reserved_control() {
        for capable in [0u8, 3, 64, 255] {
            let cap = MsiCap {
                enabled: false,
                multiple_message_capable: capable,
                multiple_message_enable: 1,
                addr_64_capable: false,
                per_vector_masking: false,
            };
            assert_eq!(msi_control_value(&cap, 1, true), None, "capable {capable}");
        }
        // Enable count the cap claims must itself be legal.
        let cap = MsiCap {
            enabled: false,
            multiple_message_capable: 4,
            multiple_message_enable: 8,
            addr_64_capable: false,
            per_vector_masking: false,
        };
        assert_eq!(msi_control_value(&cap, 1, true), None);
    }

    #[test]
    fn hand_built_msix_windows_and_entry_strictness() {
        let mut bars = [None; 6];
        bars[2] = Some(BarInfo {
            kind: BarKind::Memory64,
            base: 0xFEB0_0000,
            size: 0x4000,
            prefetchable: false,
        });
        let base = MsiXCap {
            enabled: false,
            function_mask: false,
            table_size: 8,
            table_bir: 2,
            table_offset: 0x3000,
            pba_bir: 2,
            pba_offset: 0x2000,
        };
        assert!(base.windows_valid(&bars, 6));
        for bad in [
            MsiXCap {
                table_size: 0,
                ..base
            },
            MsiXCap {
                table_size: 2049,
                ..base
            },
            MsiXCap {
                table_offset: 0x3004,
                ..base
            }, // not qword aligned
            MsiXCap {
                pba_offset: 0x2004,
                ..base
            },
        ] {
            assert!(!bad.windows_valid(&bars, 6), "{bad:?}");
        }
        // An unmasked entry naming address 0 would deliver to
        // nowhere/the wrong place; masked placeholder is fine.
        assert_eq!(decode_msix_entry(&[0, 0, 0x40, 0]), None);
        assert!(decode_msix_entry(&[0, 0, 0x40, 1]).is_some());
    }

    #[test]
    fn capability_walk_flags_duplicate_and_bogus_msi() {
        let addr = PciAddress::new(0, 0, 0, 0);
        let mut caps = [Capability { id: 0, offset: 0 }; 8];
        // Two MSI caps: a function has at most one; the second
        // makes the list ambiguous, never a clean inventory.
        let mut d = [0u32; 64];
        d[0x40 / 4] = 0x0000_5005; // MSI ctrl 0, next 0x50
        d[0x50 / 4] = 0x0000_0005; // MSI again
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "duplicate MSI");
        // MSI with reserved MMC encoding counted as present.
        let mut d = [0u32; 64];
        d[0x40 / 4] = (6u32 << 17) | 0x05; // ctrl MMC=6 reserved
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "bogus MSI control");
        // Two MSI-X caps likewise; MSI-X reserved ctrl bits too.
        let mut d = [0u32; 64];
        d[0x40 / 4] = 0x0000_5011;
        d[0x50 / 4] = 0x0000_0011;
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "duplicate MSI-X");
        let mut d = [0u32; 64];
        d[0x40 / 4] = (1u32 << 27) | 0x11; // ctrl reserved bit 11
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "bogus MSI-X control");
        // Vendor cap claiming length 0: next pointer would land
        // inside a structure of unknown extent.
        let mut d = [0u32; 64];
        d[0x40 / 4] = 0x0000_5009; // vendor len 0, next 0x50
        d[0x50 / 4] = 0x0000_0011;
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "vendor cap length 0");
    }
}

#[cfg(test)]
mod proof3_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// Config space where BAR0 restore writes are ignored (device
    /// keeps the all-ones sizing mask), modelling a broken/hostile
    /// function whose BAR cannot be put back.
    struct StickyBarCfg {
        dwords: [u32; 64],
        command_writes: Vec<u32>,
    }
    impl ConfigSpace for StickyBarCfg {
        fn read32(&mut self, _addr: PciAddress, offset: u16) -> u32 {
            self.dwords[(offset / 4) as usize & 0x3F]
        }
        fn write32(&mut self, _addr: PciAddress, offset: u16, value: u32) {
            if offset == 0x10 {
                if value == 0xFFFF_FFFF {
                    self.dwords[4] = 0xFFFF_C000; // 16 KiB mask
                }
                return; // restore write ignored
            }
            if offset == 0x04 {
                self.command_writes.push(value);
            }
            self.dwords[(offset / 4) as usize & 0x3F] = value;
        }
    }

    #[test]
    fn failed_bar_restore_keeps_decode_and_bus_master_off() {
        let mut cfg = StickyBarCfg {
            dwords: [0; 64],
            command_writes: Vec::new(),
        };
        cfg.dwords[0] = 0x1234_8086; // vendor/device
        cfg.dwords[1] = (command::MEMORY_SPACE | command::BUS_MASTER) as u32;
        cfg.dwords[2] = 0x0200_0000; // class network
        cfg.dwords[4] = 0xFEB0_0000; // BAR0 memory32
        let mut out = [PciDevice::EMPTY; 4];
        let stats = enumerate(&mut cfg, 0, 0, true, &mut out);
        assert!(stats.restore_mismatches >= 1);
        // The final command state must not re-enable decode/DMA
        // through a BAR known not to hold its original value.
        let final_cmd = (cfg.dwords[1] & 0xFFFF) as u16;
        assert_eq!(
            final_cmd & (command::IO_SPACE | command::MEMORY_SPACE | command::BUS_MASTER),
            0
        );
    }

    /// Two nested bridges: root bridge claims buses 2..=2, the
    /// bridge on bus 2 claims bus 3, outside the parent window.
    struct BridgeCfg {
        funcs: Vec<(u8, u8, [u32; 64])>,
    }
    impl BridgeCfg {
        fn add(&mut self, bus: u8, dev: u8, dwords: &[(u16, u32)]) {
            let mut arr = [0u32; 64];
            for &(off, v) in dwords {
                arr[(off / 4) as usize] = v;
            }
            self.funcs.push((bus, dev, arr));
        }
    }
    impl ConfigSpace for BridgeCfg {
        fn read32(&mut self, addr: PciAddress, offset: u16) -> u32 {
            if addr.function != 0 {
                return 0xFFFF_FFFF;
            }
            match self
                .funcs
                .iter()
                .find(|(b, d, _)| *b == addr.bus && *d == addr.device)
            {
                Some((_, _, arr)) => arr[(offset / 4) as usize & 0x3F],
                None => 0xFFFF_FFFF,
            }
        }
        fn write32(&mut self, _addr: PciAddress, _offset: u16, _value: u32) {}
    }

    #[test]
    fn bridge_recursion_stays_inside_parent_subordinate_window() {
        let mut cfg = BridgeCfg { funcs: Vec::new() };
        // Bridge on bus 0: primary 0, secondary 2, subordinate 2.
        cfg.add(
            0,
            1,
            &[
                (0x00, 0x244E_8086),
                (0x08, 0x0604_0000),
                (0x0C, 0x0001_0000),
                (0x18, 0x0002_0200),
            ],
        );
        // Bridge on bus 2 claiming secondary/subordinate 3.
        cfg.add(
            2,
            1,
            &[
                (0x00, 0x244E_8086),
                (0x08, 0x0604_0000),
                (0x0C, 0x0001_0000),
                (0x18, 0x0003_0302),
            ],
        );
        // Endpoint on bus 3: must not be inventoried via this path.
        cfg.add(3, 0, &[(0x00, 0x1234_8086), (0x08, 0x0200_0000)]);
        let mut out = [PciDevice::EMPTY; 8];
        let stats = enumerate(&mut cfg, 0, 0, false, &mut out);
        assert_eq!(stats.buses_scanned, 2); // buses 0 and 2 only
        assert!(stats.buses_dropped >= 1);
        assert!(out[..stats.devices].iter().all(|d| d.address.bus != 3));
    }

    #[test]
    fn io_bar_outside_port_space_is_not_usable() {
        let bar = BarInfo {
            kind: BarKind::Io,
            base: 0x1_0000,
            size: 256,
            prefetchable: false,
        };
        assert!(!bar.is_usable());
        let ok = BarInfo {
            base: 0xC000,
            ..bar
        };
        assert!(ok.is_usable());
        // Oversized I/O window spilling past 64 KiB likewise.
        let big = BarInfo {
            base: 0x8000,
            size: 0x1_0000,
            ..bar
        };
        assert!(!big.is_usable());
    }

    #[test]
    fn bar_window_rejects_zero_len_and_last_slot_memory64() {
        let bar = BarInfo {
            kind: BarKind::Memory32,
            base: 0xFEB0_0000,
            size: 0x4000,
            prefetchable: false,
        };
        assert_eq!(bar_window(&bar, 6, 0, 0x4000, 0), None);
        assert_eq!(bar_window(&bar, 6, 0, 0, 0), None);
        assert_eq!(bar_window(&bar, 6, 0, 0, 16), Some(0xFEB0_0000));
        let bar64 = BarInfo {
            kind: BarKind::Memory64,
            ..bar
        };
        assert_eq!(bar_window(&bar64, 6, 5, 0, 16), None);
        assert_eq!(bar_window(&bar64, 6, 4, 0, 16), Some(0xFEB0_0000));
    }

    #[test]
    fn virtio_multiplier_only_for_notify_caps() {
        // COMMON cap, cap_len 20, trailing dword is not a multiplier.
        let dwords = [
            (virtio_cfg::COMMON as u32) << 24 | 20 << 16 | cap_id::VENDOR_SPECIFIC as u32,
            0, // bar 0
            0, // offset
            0x38,
            0xDEAD_BEEF,
        ];
        let cap = decode_virtio_cap(&dwords).unwrap();
        assert_eq!(cap.notify_off_multiplier, 0);
    }
}

#[cfg(test)]
mod proof3_cap_tests {
    use super::*;

    struct Cfg([u32; 64]);
    impl ConfigSpace for Cfg {
        fn read32(&mut self, _a: PciAddress, off: u16) -> u32 {
            self.0[(off / 4) as usize & 0x3F]
        }
        fn write32(&mut self, _a: PciAddress, _off: u16, _v: u32) {}
    }
    fn hdr(id: u8, next: u8, hi: u16) -> u32 {
        id as u32 | (next as u32) << 8 | (hi as u32) << 16
    }

    #[test]
    fn cap_extent_overlap_and_duplicate_pcie_are_incomplete() {
        let addr = PciAddress::new(0, 0, 0, 0);
        // PCIe cap at 0x40 (structure >= 0x3C bytes) with next
        // pointing inside itself at 0x44: not a clean list.
        let mut d = [0u32; 64];
        d[0x40 / 4] = hdr(cap_id::PCIE, 0x44, 0);
        d[0x44 / 4] = hdr(cap_id::VENDOR_SPECIFIC, 0, 4);
        let mut caps = [Capability { id: 0, offset: 0 }; 8];
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "vendor cap inside PCIe structure");

        // Vendor cap whose body extends over an earlier cap.
        let mut d = [0u32; 64];
        d[0x60 / 4] = hdr(cap_id::POWER_MANAGEMENT, 0x40, 0);
        d[0x40 / 4] = hdr(cap_id::VENDOR_SPECIFIC, 0, 0x30);
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x60, &mut caps);
        assert!(incomplete, "cap body overlapping earlier cap");

        // Two PCIe caps on one function.
        let mut d = [0u32; 64];
        d[0x40 / 4] = hdr(cap_id::PCIE, 0x80, 0);
        d[0x80 / 4] = hdr(cap_id::PCIE, 0, 0);
        let (_, incomplete) = walk_capabilities(&mut Cfg(d), addr, 0x40, &mut caps);
        assert!(incomplete, "duplicate PCIe cap");
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn virtio_pci_cfg_cap_needs_its_cap_data_tail() {
        // The pci-cfg cap is a 20-byte structure (16-byte cap
        // plus cap_data): a 16-byte claim truncates the tail,
        // the same truncation the notify multiplier check
        // already refuses. Longer claims stay accepted.
        let cap = |cfg_type: u8, cap_len: u8| {
            let d0 = 0x09u32 | ((cap_len as u32) << 16) | ((cfg_type as u32) << 24);
            decode_virtio_cap(&[d0, 4, 0, 0x1000, 4, 0, 0, 0])
        };
        assert!(cap(virtio_cfg::PCI, 20).is_some());
        assert!(cap(virtio_cfg::PCI, 24).is_some());
        assert_eq!(cap(virtio_cfg::PCI, 16), None);
        assert!(cap(virtio_cfg::COMMON, 16).is_some());
        assert!(cap(virtio_cfg::NOTIFY, 20).is_some());
        assert_eq!(cap(virtio_cfg::NOTIFY, 16), None);
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_msi_reserved_vectors_and_broadcast_dest_refused() {
        for v in [0x80u8, 0xFE, 0xFF] {
            assert_eq!(msi_message_data(v), None, "vector {v:#x}");
        }
        assert_eq!(msi_message_data(0x40), Some(0x40));
        assert_eq!(msi_message_address(0xFF), None);
        assert_eq!(msi_message_address(3), Some(0xFEE0_3000));
    }

    #[test]
    fn proof28_unmasked_msix_entry_must_name_lapic_fixed_delivery() {
        // Armed entry to a non-LAPIC address: a device write to
        // arbitrary memory, not an interrupt message.
        assert_eq!(decode_msix_entry(&[0x1000, 0, 0x40, 0]), None);
        assert_eq!(decode_msix_entry(&[0xFEE0_3000, 1, 0x40, 0]), None);
        // Broadcast destination, exception/syscall/reserved
        // vectors, and non-fixed delivery-mode bits.
        assert_eq!(decode_msix_entry(&[0xFEEF_F000, 0, 0x40, 0]), None);
        for data in [14u32, 0x80, 0xFE, 0xFF, 0x40 | (1 << 8), 0x40 | (1 << 14)] {
            assert_eq!(
                decode_msix_entry(&[0xFEE0_3000, 0, data, 0]),
                None,
                "data {data:#x}"
            );
        }
        // Reserved address bits (outside the destination id) set.
        assert_eq!(
            decode_msix_entry(&[0xFEE0_3000 | (1 << 4), 0, 0x40, 0]),
            None
        );
        assert_eq!(decode_msix_entry(&[0xFEE0_3000 | 0xC, 0, 0x40, 0]), None);
        let e = decode_msix_entry(&[0xFEE0_3000, 0, 0x40, 0]).unwrap();
        assert!(!e.masked);
        // A masked placeholder may still carry anything.
        assert!(decode_msix_entry(&[0, 0, 0x40, 1]).is_some());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_absent_device_id_ffff_is_no_device() {
        // Device id 0xFFFF is the absent-device readback,
        // like vendor 0xFFFF: a config read returning it is
        // not a present device to bind a driver to.
        assert!(PciId::from_config_dwords(0xFFFF_8086, 0x0600_0000).is_none());
        assert!(PciId::from_config_dwords(0x1234_8086, 0x0600_0000).is_some());
    }
}
