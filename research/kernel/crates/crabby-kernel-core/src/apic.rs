//! APIC / IOAPIC encodings and ACPI MADT parsing (pure logic).
//!
//! Register *access* (MMIO or x2APIC MSRs) lives in the boot crate;
//! everything that is just bit layout or table parsing lives here
//! and is host-tested. The MADT is how firmware tells us where the
//! local APIC and IOAPIC(s) are and how legacy ISA IRQs are wired
//! to IOAPIC inputs (GSIs) — guessing those addresses works on QEMU
//! defaults and breaks on real machines, so we parse.

/// Default LAPIC MMIO base when firmware gives us nothing better.
pub const DEFAULT_LAPIC_BASE: u64 = 0xFEE0_0000;
/// Default IOAPIC MMIO base (QEMU/typical PC).
pub const DEFAULT_IOAPIC_BASE: u64 = 0xFEC0_0000;

// Local APIC register offsets (MMIO; x2APIC MSR = 0x800 + off/16).
pub mod lapic_reg {
    pub const ID: u32 = 0x20;
    pub const VERSION: u32 = 0x30;
    pub const TPR: u32 = 0x80;
    pub const EOI: u32 = 0xB0;
    pub const SVR: u32 = 0xF0;
    pub const ESR: u32 = 0x280;
    pub const LVT_CMCI: u32 = 0x2F0;
    pub const LVT_TIMER: u32 = 0x320;
    pub const LVT_THERMAL: u32 = 0x330;
    pub const LVT_PERFMON: u32 = 0x340;
    pub const LVT_LINT0: u32 = 0x350;
    pub const LVT_LINT1: u32 = 0x360;
    pub const LVT_ERROR: u32 = 0x370;
    pub const TIMER_INITIAL: u32 = 0x380;
    pub const TIMER_CURRENT: u32 = 0x390;
    pub const TIMER_DIVIDE: u32 = 0x3E0;
}

pub const LVT_MASKED: u32 = 1 << 16;
pub const LVT_TIMER_PERIODIC: u32 = 1 << 17;

/// Spurious-interrupt vector register value: software-enable bit
/// plus the spurious vector (low byte, must have low 4 bits set on
/// some CPUs — 0xFF satisfies that).
pub fn svr_value(spurious_vector: u8) -> u32 {
    // Vectors 0..32 are CPU exceptions: programming one as the
    // spurious vector aliases an exception handler. Intel also
    // requires the low nibble to be 1111. Refuse anything else
    // by leaving the LAPIC software-disabled (0) instead of
    // programming a vector the hardware may not deliver as-is.
    if spurious_vector < 32 || spurious_vector & 0x0F != 0x0F {
        return 0;
    }
    (1 << 8) | spurious_vector as u32
}

/// x2APIC MSR number for a LAPIC register offset
/// (MSR = 0x800 + offset/16). `None` for offsets that are not
/// real x2APIC registers: alignment alone is not enough, since
/// reserved offsets (0x00, 0x40, 0xC0, the ICR-high dword at
/// 0x310, ...) map to reserved MSRs that #GP on access.
pub fn x2apic_msr(lapic_offset: u32) -> Option<u32> {
    let known = matches!(
        lapic_offset,
        0x20 | 0x30 // ID, version
        | 0x80 | 0xA0 | 0xB0 | 0xD0 | 0xF0 // TPR, PPR, EOI, LDR, SVR
        | 0x280 | 0x2F0 // ESR, LVT CMCI
        | 0x300 // ICR (single MSR in x2APIC; no 0x310 high half)
        | 0x320 | 0x330 | 0x340 | 0x350 | 0x360 | 0x370 // LVTs
        | 0x380 | 0x390 | 0x3E0 // timer initial/current/divide
        | 0x3F0 // self-IPI
    ) || (0x100..=0x270).contains(&lapic_offset) && lapic_offset % 16 == 0; // ISR/TMR/IRR
    if !known {
        return None;
    }
    Some(0x800 + lapic_offset / 16)
}

/// Decode an IOAPIC version register (indirect offset 0x01):
/// (version, max redirection entry). Pin count is max+1; a
/// caller routing a GSI must check its pin against this.
pub fn ioapic_version(reg: u32) -> (u8, u8) {
    // Reserved bits (15:8 and 31:24) set, or a zero version,
    // is not a real IOAPIC version register; (0, 0) refuses
    // pin counts decoded from it.
    if reg & 0xFF00_FF00 != 0 || reg & 0xFF == 0 {
        return (0, 0);
    }
    ((reg & 0xFF) as u8, ((reg >> 16) & 0xFF) as u8)
}

/// Vectors this kernel assigns to non-IRQ handlers (see
/// `crate::x86`): the ring-3 syscall gate, the APIC error
/// vector, and the spurious vector. A timer/IOAPIC/MSI entry
/// delivering one aliases that handler instead of an IRQ.
pub(crate) fn is_reserved_vector(vector: u8) -> bool {
    vector < 32
        || matches!(
            vector,
            crate::x86::VEC_SYSCALL | crate::x86::VEC_APIC_ERROR | crate::x86::VEC_SPURIOUS
        )
}

pub fn lvt_timer_value(vector: u8, periodic: bool, masked: bool) -> u32 {
    let mut v = vector as u32;
    if periodic {
        v |= LVT_TIMER_PERIODIC;
    }
    // An exception/reserved vector must never be delivered as
    // a timer IRQ; mask it rather than alias that handler.
    if masked || is_reserved_vector(vector) {
        v |= LVT_MASKED;
    }
    v
}

/// Divide-configuration register encoding for a power-of-two
/// divisor. The encoding is not log2: values 0..=3 are /2../16 and
/// 8..=11 are /32../1, a historical quirk worth one tested function.
pub fn timer_divide_value(divisor: u32) -> Option<u32> {
    Some(match divisor {
        1 => 0xB,
        2 => 0x0,
        4 => 0x1,
        8 => 0x2,
        16 => 0x3,
        32 => 0x8,
        64 => 0x9,
        128 => 0xA,
        _ => return None,
    })
}

/// From a calibration measurement (`ticks` counted over
/// `calibration_us` microseconds) compute the initial count for a
/// periodic timer at `hz`. Returns `None` for a measurement that
/// cannot be real (zero ticks, or a count that overflows 32 bits),
/// so the caller falls back loudly instead of programming garbage.
pub fn timer_initial_for_hz(ticks: u32, calibration_us: u64, hz: u64) -> Option<u32> {
    // Plausibility bounds for this kernel: a periodic rate
    // above 10 kHz is an interrupt storm, not a timer, and an
    // initial count under 100 ticks cannot be calibrated
    // honestly from a PIT/HPET window.
    if ticks == 0 || calibration_us == 0 || hz == 0 || hz > 10_000 {
        return None;
    }
    // ticks_per_second = ticks * 1e6 / calibration_us; initial =
    // ticks_per_second / hz. u64 math, checked at the end.
    let per_second = (ticks as u64).checked_mul(1_000_000)? / calibration_us;
    // The LAPIC timer runs off the bus/crystal clock (tens to
    // hundreds of MHz in practice), never the multi-GHz core
    // clock: a faster claimed rate is a broken calibration
    // read (e.g. ticks counted over a window far shorter than
    // claimed), not a timer to program.
    if per_second > 2_000_000_000 {
        return None;
    }
    let initial = per_second / hz;
    if initial < 100 || initial > u32::MAX as u64 {
        return None;
    }
    Some(initial as u32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarity {
    ActiveHigh,
    ActiveLow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Edge,
    Level,
}

/// Encode an IOAPIC redirection-table entry as its (low, high)
/// 32-bit register pair. Fixed delivery, physical destination.
pub fn ioapic_redir_entry(
    vector: u8,
    dest_lapic_id: u8,
    polarity: Polarity,
    trigger: Trigger,
    masked: bool,
) -> (u32, u32) {
    let mut low = vector as u32;
    if polarity == Polarity::ActiveLow {
        low |= 1 << 13;
    }
    if trigger == Trigger::Level {
        low |= 1 << 15;
    }
    // Exception/reserved vectors are masked, never delivered;
    // destination 0xFF is the xAPIC broadcast id, not one
    // LAPIC an IRQ may be routed to.
    if masked || is_reserved_vector(vector) || dest_lapic_id == 0xFF {
        low |= 1 << 16;
    }
    let high = (dest_lapic_id as u32) << 24;
    (low, high)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoApicInfo {
    pub id: u8,
    pub address: u64,
    pub gsi_base: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqOverride {
    pub source_irq: u8,
    pub gsi: u32,
    pub polarity: Polarity,
    pub trigger: Trigger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtInfo {
    pub lapic_address: u64,
    /// MADT flags bit 0: legacy dual-8259 PICs are present (and
    /// must be masked before IOAPIC delivery is trusted).
    pub pcat_compat: bool,
    pub ioapics: [Option<IoApicInfo>; 4],
    pub ioapic_count: usize,
    pub overrides: [Option<IrqOverride>; 16],
    pub override_count: usize,
    pub lapic_ids: [u8; 32],
    pub lapic_count: usize,
    /// Enabled LAPIC entries only (flags bit 0 or online-capable
    /// bit 1); `lapic_count` counts all entries seen.
    pub lapic_enabled_count: usize,
    /// x2APIC processor entries (MADT type 9): ids can exceed
    /// 255, so they are not folded into `lapic_ids`. Counted so
    /// an x2APIC-only table is an explicit inventory, not an
    /// silently empty CPU list.
    pub x2apic_ids: [u32; 32],
    pub x2apic_count: usize,
    pub x2apic_enabled_count: usize,
}

impl MadtInfo {
    pub fn new() -> Self {
        MadtInfo {
            lapic_address: DEFAULT_LAPIC_BASE,
            pcat_compat: false,
            ioapics: [None; 4],
            ioapic_count: 0,
            overrides: [None; 16],
            override_count: 0,
            lapic_ids: [0; 32],
            lapic_count: 0,
            lapic_enabled_count: 0,
            x2apic_ids: [0; 32],
            x2apic_count: 0,
            x2apic_enabled_count: 0,
        }
    }

    /// The IOAPIC that owns `gsi`, if any. Ownership range is
    /// checked by the caller against the IOAPIC version register
    /// (max redirection entry); here we pick the last IOAPIC whose
    /// base is <= gsi, the standard interpretation.
    pub fn ioapic_for_gsi(&self, gsi: u32) -> Option<IoApicInfo> {
        let mut best: Option<IoApicInfo> = None;
        // Only the first ioapic_count slots are live; a hand-built
        // info with stale entries past the count must not match.
        for entry in self.ioapics[..self.ioapic_count.min(self.ioapics.len())]
            .iter()
            .flatten()
        {
            if entry.gsi_base <= gsi && best.is_none_or(|b| entry.gsi_base >= b.gsi_base) {
                best = Some(*entry);
            }
        }
        best
    }

    /// The IOAPIC + pin owning `gsi`, bounded by that IOAPIC's
    /// max redirection entry (from its version register).
    /// `ioapic_for_gsi` alone cannot prove the pin exists.
    pub fn pin_for_gsi(&self, gsi: u32, max_redir_entry: u8) -> Option<(IoApicInfo, u8)> {
        let ioapic = self.ioapic_for_gsi(gsi)?;
        let pin = gsi.checked_sub(ioapic.gsi_base)?;
        if pin > max_redir_entry as u32 {
            return None;
        }
        Some((ioapic, pin as u8))
    }

    /// Total enabled processors across LAPIC + x2APIC entries.
    pub fn enabled_cpu_count(&self) -> usize {
        // Clamp forged counts to the inventoried processor
        // counts (and capacity): pub fields must not overflow
        // or invent CPUs that were never listed.
        self.lapic_enabled_count
            .min(self.lapic_count)
            .min(self.lapic_ids.len())
            + self
                .x2apic_enabled_count
                .min(self.x2apic_count)
                .min(self.x2apic_ids.len())
    }

    /// Resolve a legacy ISA IRQ to (GSI, polarity, trigger). Default
    /// ISA wiring is identity GSI, active-high, edge-triggered;
    /// MADT interrupt-source overrides replace any of the three
    /// (the classic case is IRQ0 -> GSI2 on many boards).
    /// Non-ISA IRQs (> 15) are refused, not identity-mapped.
    pub fn gsi_for_isa_irq(&self, irq: u8) -> Option<(u32, Polarity, Trigger)> {
        if irq > 15 {
            return None;
        }
        for entry in self.overrides[..self.override_count.min(self.overrides.len())]
            .iter()
            .flatten()
        {
            if entry.source_irq == irq {
                return Some((entry.gsi, entry.polarity, entry.trigger));
            }
        }
        Some((irq as u32, Polarity::ActiveHigh, Trigger::Edge))
    }
}

impl Default for MadtInfo {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadtError {
    TooShort,
    BadSignature,
    BadChecksum,
    BadLength,
    /// An entry claims a length that runs past the table or is
    /// smaller than its own header.
    BadEntry,
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Parse an ACPI MADT ("APIC" table) from its full table bytes.
/// Unknown entry types are skipped (x2APIC entries, GIC entries on
/// other architectures, etc.); structurally broken entries are an
/// error, not a guess.
pub fn parse_madt(bytes: &[u8]) -> Result<MadtInfo, MadtError> {
    // SDT header (36) + LAPIC address (4) + flags (4).
    if bytes.len() < 44 {
        return Err(MadtError::TooShort);
    }
    if &bytes[0..4] != b"APIC" {
        return Err(MadtError::BadSignature);
    }
    // SDT identity fields are printable labels (zero padding
    // aside), as in acpi::parse_sdt: control bytes are log
    // injection, not firmware identity.
    if bytes[10..16]
        .iter()
        .chain(&bytes[16..24])
        .chain(&bytes[28..32])
        .any(|&b| b != 0 && !(0x20..=0x7E).contains(&b))
    {
        return Err(MadtError::BadSignature);
    }
    let length = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if length < 44 || length > bytes.len() {
        return Err(MadtError::BadLength);
    }
    if !checksum_ok(&bytes[..length]) {
        return Err(MadtError::BadChecksum);
    }
    let mut info = MadtInfo::new();
    info.lapic_address = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as u64;
    let flags = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
    if flags & !1 != 0 {
        return Err(MadtError::BadEntry); // reserved MADT flag bits
    }
    info.pcat_compat = flags & 1 != 0;

    let mut off = 44usize;
    let mut seen_lapic_override = false;
    // Processor UIDs across LAPIC + x2APIC entries: one UID
    // naming two APIC ids is a forged/ambiguous inventory.
    let mut uids = [0u32; 64];
    let mut uid_count = 0usize;
    // Per-form processor UIDs: a LAPIC NMI names a LAPIC-form
    // processor (or 0xFF = all), an x2APIC NMI an x2APIC-form
    // one; pooling them let each form validate against the
    // other's inventory (and leaked the 0xFF sentinel).
    let mut lapic_uids = [0u32; 64];
    let mut lapic_uid_count = 0usize;
    let mut x2_uids = [0u32; 64];
    let mut x2_uid_count = 0usize;
    // Enabled (or online-capable) UIDs per form: NMI routing
    // to a disabled processor, or an all-processors sentinel
    // for a form with no enabled processor, names nobody.
    let mut lapic_enabled_uids = [0u32; 64];
    let mut lapic_enabled_uid_count = 0usize;
    let mut x2_enabled_uids = [0u32; 64];
    let mut x2_enabled_uid_count = 0usize;
    // NMI entries validated cross-entry after the walk (their
    // processor/IOAPIC may be declared later in the table).
    // (uid, lint, flags): a second entry for the same uid+lint
    // is conflicting NMI programming, not redundancy.
    let mut lapic_nmis = [(0u32, 0u8, 0u16); 32];
    let mut lapic_nmi_count = 0usize;
    let mut x2_nmis = [(0u32, 0u8, 0u16); 32];
    let mut x2_nmi_count = 0usize;
    let mut nmi_gsis = [0u32; 32];
    let mut nmi_gsi_count = 0usize;
    let mps_flags_ok = |f: u16| f & !0b1111 == 0 && f & 0b11 != 2 && (f >> 2) & 0b11 != 2;
    while off + 2 <= length {
        let entry_type = bytes[off];
        let entry_len = bytes[off + 1] as usize;
        if entry_len < 2 || off + entry_len > length {
            return Err(MadtError::BadEntry);
        }
        let e = &bytes[off..off + entry_len];
        // A known entry type with a truncated body is a broken
        // table, not an entry to silently skip: skipping an
        // IOAPIC entry would leave the caller on guessed defaults.
        // Known x86 entry types have exact lengths: a longer
        // entry carries trailing bytes nobody walks, and a
        // shorter one is truncated. Defined non-x86 types
        // (SAPIC/platform sources, GIC, RISC-V/LoongArch PICs)
        // in an APIC table are a mixed/forged inventory, not
        // skippable unknowns; only truly unknown types skip.
        let exact_len = match entry_type {
            0 => Some(8),   // processor LAPIC
            1 => Some(12),  // IOAPIC
            2 => Some(10),  // interrupt source override
            3 => Some(8),   // NMI source
            4 => Some(6),   // LAPIC NMI
            5 => Some(12),  // LAPIC address override
            9 => Some(16),  // processor x2APIC
            10 => Some(12), // x2APIC NMI
            6..=8 | 11..=27 => return Err(MadtError::BadEntry),
            _ => None,
        };
        if exact_len.is_some_and(|want| entry_len != want) {
            return Err(MadtError::BadEntry);
        }
        match entry_type {
            0 => {
                // Processor Local APIC: uid, apic id, flags u32.
                {
                    let apic_id = e[3];
                    let eflags = u32::from_le_bytes(e[4..8].try_into().unwrap());
                    if uid_count >= uids.len() || uids[..uid_count].contains(&(e[2] as u32)) {
                        return Err(MadtError::BadEntry);
                    }
                    uids[uid_count] = e[2] as u32;
                    uid_count += 1;
                    lapic_uids[lapic_uid_count] = e[2] as u32;
                    lapic_uid_count += 1;
                    // Capacity truncation and duplicate ids are
                    // both false-complete CPU inventories: reject
                    // the table rather than silently drop a CPU
                    // or count one APIC id twice.
                    // 0xFF is the broadcast/reserved xAPIC id and
                    // the LAPIC-NMI all-processors UID sentinel:
                    // neither names one schedulable processor.
                    if eflags & !0b11 != 0
                        || apic_id == 0xFF
                        || e[2] == 0xFF
                        || info.lapic_count >= info.lapic_ids.len()
                        || info.lapic_ids[..info.lapic_count].contains(&apic_id)
                        || info.x2apic_ids[..info.x2apic_count].contains(&(apic_id as u32))
                    {
                        return Err(MadtError::BadEntry);
                    }
                    info.lapic_ids[info.lapic_count] = apic_id;
                    info.lapic_count += 1;
                    if eflags & 0b11 != 0 {
                        info.lapic_enabled_count += 1;
                        lapic_enabled_uids[lapic_enabled_uid_count] = e[2] as u32;
                        lapic_enabled_uid_count += 1;
                    }
                }
            }
            1 => {
                // IOAPIC: id, reserved, address u32, gsi base u32.
                let address = u32::from_le_bytes(e[4..8].try_into().unwrap()) as u64;
                if e[3] != 0 || address == 0 || address % 4096 != 0 {
                    return Err(MadtError::BadEntry);
                }
                // Duplicate GSI base or address is ambiguous IRQ
                // routing (last-wins would reroute to a forged
                // IOAPIC): reject the table, do not guess.
                let gsi_base = u32::from_le_bytes(e[8..12].try_into().unwrap());
                // The 24-pin GSI range must not wrap past
                // u32::MAX, or pin-ownership arithmetic wraps.
                if gsi_base.checked_add(23).is_none() {
                    return Err(MadtError::BadEntry);
                }
                if info.ioapics[..info.ioapic_count]
                    .iter()
                    .flatten()
                    .any(|p| p.gsi_base == gsi_base || p.address == address || p.id == e[2])
                {
                    return Err(MadtError::BadEntry);
                }
                // A dropped IOAPIC is dropped IRQ routing the
                // caller believes it has: fail closed.
                if info.ioapic_count >= info.ioapics.len() {
                    return Err(MadtError::BadEntry);
                }
                info.ioapics[info.ioapic_count] = Some(IoApicInfo {
                    id: e[2],
                    address,
                    gsi_base,
                });
                info.ioapic_count += 1;
            }
            2 => {
                // Interrupt Source Override: bus, source, gsi, flags.
                // Only bus 0 (ISA) with an ISA source IRQ is an ISA
                // override; anything else must not reroute ISA IRQs.
                let iflags = u16::from_le_bytes(e[8..10].try_into().unwrap());
                // Polarity/trigger value 2 is reserved, not the
                // bus default: guessing high/edge misroutes.
                if e[2] != 0
                    || e[3] > 15
                    || iflags & !0b1111 != 0
                    || iflags & 0b11 == 2
                    || (iflags >> 2) & 0b11 == 2
                {
                    return Err(MadtError::BadEntry);
                }
                let gsi = u32::from_le_bytes(e[4..8].try_into().unwrap());
                if info.overrides[..info.override_count]
                    .iter()
                    .flatten()
                    .any(|p| p.source_irq == e[3] || p.gsi == gsi)
                {
                    // Duplicate source, or two ISA IRQs onto
                    // one GSI pin with possibly conflicting
                    // polarity/trigger programming.
                    return Err(MadtError::BadEntry);
                }
                if info.override_count >= info.overrides.len() {
                    return Err(MadtError::BadEntry);
                }
                info.overrides[info.override_count] = Some(IrqOverride {
                    source_irq: e[3],
                    gsi,
                    polarity: match iflags & 0b11 {
                        3 => Polarity::ActiveLow,
                        _ => Polarity::ActiveHigh, // 0 = bus default, 1 = high
                    },
                    trigger: match (iflags >> 2) & 0b11 {
                        3 => Trigger::Level,
                        _ => Trigger::Edge, // 0 = bus default, 1 = edge
                    },
                });
                info.override_count += 1;
            }
            5 => {
                // Local APIC Address Override: reserved u16, addr u64.
                // A second override is last-wins ambiguity over
                // where every LAPIC register write goes.
                if seen_lapic_override || e[2] != 0 || e[3] != 0 {
                    return Err(MadtError::BadEntry);
                }
                seen_lapic_override = true;
                info.lapic_address = u64::from_le_bytes(e[4..12].try_into().unwrap());
            }
            9 => {
                // Processor Local x2APIC: reserved u16, id u32,
                // flags u32, uid u32.
                let apic_id = u32::from_le_bytes(e[4..8].try_into().unwrap());
                let eflags = u32::from_le_bytes(e[8..12].try_into().unwrap());
                let uid = u32::from_le_bytes(e[12..16].try_into().unwrap());
                if e[2] != 0
                    || e[3] != 0
                    || eflags & !0b11 != 0
                    // 0xFFFF_FFFF is the x2APIC broadcast id and
                    // the x2APIC-NMI all-processors UID sentinel.
                    || apic_id == 0xFFFF_FFFF
                    || uid == 0xFFFF_FFFF
                    || info.x2apic_count >= info.x2apic_ids.len()
                    || info.x2apic_ids[..info.x2apic_count].contains(&apic_id)
                    || (apic_id <= u8::MAX as u32
                        && info.lapic_ids[..info.lapic_count].contains(&(apic_id as u8)))
                    || uid_count >= uids.len()
                    || uids[..uid_count].contains(&uid)
                {
                    return Err(MadtError::BadEntry);
                }
                uids[uid_count] = uid;
                uid_count += 1;
                x2_uids[x2_uid_count] = uid;
                x2_uid_count += 1;
                info.x2apic_ids[info.x2apic_count] = apic_id;
                info.x2apic_count += 1;
                if eflags & 0b11 != 0 {
                    info.x2apic_enabled_count += 1;
                    x2_enabled_uids[x2_enabled_uid_count] = uid;
                    x2_enabled_uid_count += 1;
                }
            }
            3 => {
                // NMI Source: flags u16, GSI u32. A second source
                // on the same GSI is conflicting polarity/trigger
                // programming for one pin.
                let iflags = u16::from_le_bytes(e[2..4].try_into().unwrap());
                let gsi = u32::from_le_bytes(e[4..8].try_into().unwrap());
                if !mps_flags_ok(iflags)
                    || nmi_gsi_count >= nmi_gsis.len()
                    || nmi_gsis[..nmi_gsi_count].contains(&gsi)
                {
                    return Err(MadtError::BadEntry);
                }
                nmi_gsis[nmi_gsi_count] = gsi;
                nmi_gsi_count += 1;
            }
            4 => {
                // LAPIC NMI: UID u8 (0xFF = all), flags u16, LINT u8.
                let iflags = u16::from_le_bytes(e[3..5].try_into().unwrap());
                if !mps_flags_ok(iflags)
                    || e[5] > 1
                    || lapic_nmi_count >= lapic_nmis.len()
                    || lapic_nmis[..lapic_nmi_count].iter().any(|&(uid, lint, _)| {
                        lint == e[5] && (uid == e[2] as u32 || uid == 0xFF || e[2] == 0xFF)
                    })
                {
                    return Err(MadtError::BadEntry);
                }
                lapic_nmis[lapic_nmi_count] = (e[2] as u32, e[5], iflags);
                lapic_nmi_count += 1;
            }
            10 => {
                // x2APIC NMI: flags u16, UID u32, LINT u8, reserved 3.
                let iflags = u16::from_le_bytes(e[2..4].try_into().unwrap());
                let uid = u32::from_le_bytes(e[4..8].try_into().unwrap());
                if !mps_flags_ok(iflags)
                    || e[8] > 1
                    || e[9] != 0
                    || e[10] != 0
                    || e[11] != 0
                    || x2_nmi_count >= x2_nmis.len()
                    || x2_nmis[..x2_nmi_count].iter().any(|&(u, lint, _)| {
                        lint == e[8] && (u == uid || u == 0xFFFF_FFFF || uid == 0xFFFF_FFFF)
                    })
                {
                    return Err(MadtError::BadEntry);
                }
                x2_nmis[x2_nmi_count] = (uid, e[8], iflags);
                x2_nmi_count += 1;
            }
            _ => {} // Unknown types: validated for length above.
        }
        off += entry_len;
    }
    if off != length {
        return Err(MadtError::BadEntry); // trailing partial entry
    }
    if info.lapic_address == 0 || info.lapic_address % 4096 != 0 {
        return Err(MadtError::BadEntry);
    }
    // Cross-entry validation: per-entry checks cannot see these.
    // An empty/all-disabled CPU inventory is not a machine we
    // can schedule on; guessing a BSP would be false-ready.
    if info.enabled_cpu_count() == 0 {
        return Err(MadtError::BadEntry);
    }
    // No IOAPIC is an empty IRQ-routing inventory: overrides
    // would already refuse as ownerless, but a table with
    // neither is not a routable machine either.
    if info.ioapic_count == 0 {
        return Err(MadtError::BadEntry);
    }
    let ioapics = &info.ioapics[..info.ioapic_count];
    for (i, a) in ioapics.iter().flatten().enumerate() {
        // LAPIC writes must not land in an IOAPIC page.
        if a.address == info.lapic_address {
            return Err(MadtError::BadEntry);
        }
        for b in ioapics[i + 1..].iter().flatten() {
            // GSI ranges must not overlap under this prototype's
            // 24-pin IOAPIC model (82093AA): bases closer than
            // 24 make pin ownership ambiguous.
            if a.gsi_base.abs_diff(b.gsi_base) < 24 {
                return Err(MadtError::BadEntry);
            }
        }
    }
    // Every override must name a GSI some IOAPIC can own
    // (base .. base+24 under the same model); an ownerless
    // override would route an ISA IRQ into nowhere.
    for ov in info.overrides[..info.override_count].iter().flatten() {
        let owned = ioapics
            .iter()
            .flatten()
            .any(|a| ov.gsi >= a.gsi_base && ov.gsi - a.gsi_base < 24);
        if !owned {
            return Err(MadtError::BadEntry);
        }
    }
    // NMI routing must name a real processor of the same form
    // (0xFF = all is the LAPIC-form sentinel only; an x2APIC NMI
    // naming 0xFF names a processor that must exist) and a GSI
    // some IOAPIC owns.
    // An override or NMI source claiming the identity GSI of
    // another ISA IRQ that keeps identity wiring puts two
    // sources on one pin. IRQ2 is the cascade, not a device
    // IRQ, so the classic IRQ0 -> GSI2 override stays legal;
    // a pin vacated by its own override is claimable.
    let identity_claimed = |gsi: u32, except: Option<u8>| {
        gsi <= 15
            && gsi != 2
            && except != Some(gsi as u8)
            && !info.overrides[..info.override_count]
                .iter()
                .flatten()
                .any(|ov| ov.source_irq == gsi as u8)
    };
    for ov in info.overrides[..info.override_count].iter().flatten() {
        if identity_claimed(ov.gsi, Some(ov.source_irq)) {
            return Err(MadtError::BadEntry);
        }
    }
    for &gsi in &nmi_gsis[..nmi_gsi_count] {
        if identity_claimed(gsi, None) {
            return Err(MadtError::BadEntry);
        }
    }
    for &(uid, _, _) in &lapic_nmis[..lapic_nmi_count] {
        let ok = if uid == 0xFF {
            lapic_enabled_uid_count > 0
        } else {
            lapic_uids[..lapic_uid_count].contains(&uid)
                && lapic_enabled_uids[..lapic_enabled_uid_count].contains(&uid)
        };
        if !ok {
            return Err(MadtError::BadEntry);
        }
    }
    for &(uid, _, _) in &x2_nmis[..x2_nmi_count] {
        // 0xFFFFFFFF is the x2APIC-form all-processors
        // sentinel, like 0xFF in the LAPIC form.
        let ok = if uid == 0xFFFF_FFFF {
            x2_enabled_uid_count > 0
        } else {
            x2_uids[..x2_uid_count].contains(&uid)
                && x2_enabled_uids[..x2_enabled_uid_count].contains(&uid)
        };
        if !ok {
            return Err(MadtError::BadEntry);
        }
    }
    // An NMI source pin an override already claims would be
    // programmed both as NMI and as a maskable IRQ.
    for &gsi in &nmi_gsis[..nmi_gsi_count] {
        if info.overrides[..info.override_count]
            .iter()
            .flatten()
            .any(|ov| ov.gsi == gsi)
        {
            return Err(MadtError::BadEntry);
        }
    }
    for &gsi in &nmi_gsis[..nmi_gsi_count] {
        let owned = ioapics
            .iter()
            .flatten()
            .any(|a| gsi >= a.gsi_base && gsi - a.gsi_base < 24);
        if !owned {
            return Err(MadtError::BadEntry);
        }
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lvt_and_svr_encodings() {
        assert_eq!(svr_value(0xFF), 0x1FF);
        assert_eq!(lvt_timer_value(0x20, true, false), 0x20 | (1 << 17));
        assert_eq!(lvt_timer_value(0x20, false, true), 0x20 | (1 << 16));
    }

    #[test]
    fn divide_encoding_quirk() {
        assert_eq!(timer_divide_value(1), Some(0xB));
        assert_eq!(timer_divide_value(2), Some(0x0));
        assert_eq!(timer_divide_value(16), Some(0x3));
        assert_eq!(timer_divide_value(128), Some(0xA));
        assert_eq!(timer_divide_value(3), None);
        assert_eq!(timer_divide_value(256), None);
    }

    #[test]
    fn calibration_math() {
        // 625,000 ticks in 10 ms at divide-16 => 62.5M ticks/s;
        // 100 Hz periodic => initial 625,000.
        assert_eq!(timer_initial_for_hz(625_000, 10_000, 100), Some(625_000));
        assert_eq!(timer_initial_for_hz(0, 10_000, 100), None);
        assert_eq!(timer_initial_for_hz(100, 0, 100), None);
        assert_eq!(timer_initial_for_hz(100, 10_000, 0), None);
    }

    #[test]
    fn redir_entry_encoding() {
        let (low, high) = ioapic_redir_entry(0x21, 0, Polarity::ActiveHigh, Trigger::Edge, false);
        assert_eq!(low, 0x21);
        assert_eq!(high, 0);
        let (low, high) = ioapic_redir_entry(0x21, 3, Polarity::ActiveLow, Trigger::Level, true);
        assert_eq!(low, 0x21 | (1 << 13) | (1 << 15) | (1 << 16));
        assert_eq!(high, 3 << 24);
    }

    fn make_madt() -> [u8; 44 + 8 + 12 + 10 + 8] {
        let mut b = [0u8; 44 + 8 + 12 + 10 + 8];
        b[0..4].copy_from_slice(b"APIC");
        let len = b.len() as u32;
        b[4..8].copy_from_slice(&len.to_le_bytes());
        b[8] = 5; // revision
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&1u32.to_le_bytes()); // PCAT compat
                                                        // LAPIC entry: type 0 len 8, uid 0, id 0, flags enabled.
        b[44] = 0;
        b[45] = 8;
        b[48..52].copy_from_slice(&1u32.to_le_bytes());
        // IOAPIC entry: type 1 len 12, id 2, addr, gsi base 0.
        b[52] = 1;
        b[53] = 12;
        b[54] = 2;
        b[56..60].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        // Override: IRQ0 -> GSI2, active-high edge (flags 0).
        b[64] = 2;
        b[65] = 10;
        b[66] = 0; // bus ISA
        b[67] = 0; // source IRQ0
        b[68..72].copy_from_slice(&2u32.to_le_bytes());
        // Second LAPIC entry, disabled.
        b[74] = 0;
        b[75] = 8;
        b[76] = 1;
        b[77] = 1;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        b
    }

    #[test]
    fn parses_madt() {
        let info = parse_madt(&make_madt()).unwrap();
        assert_eq!(info.lapic_address, 0xFEE0_0000);
        assert!(info.pcat_compat);
        assert_eq!(info.ioapic_count, 1);
        assert_eq!(info.ioapics[0].unwrap().address, 0xFEC0_0000);
        assert_eq!(info.lapic_count, 2);
        assert_eq!(info.lapic_enabled_count, 1);
        // IRQ0 rerouted to GSI2; keyboard IRQ1 keeps identity wiring.
        assert_eq!(info.gsi_for_isa_irq(0).unwrap().0, 2);
        assert_eq!(
            info.gsi_for_isa_irq(1),
            Some((1, Polarity::ActiveHigh, Trigger::Edge))
        );
        assert_eq!(info.ioapic_for_gsi(1).unwrap().id, 2);
    }

    #[test]
    fn rejects_broken_madt() {
        let mut b = make_madt();
        b[36] ^= 0xFF;
        assert_eq!(parse_madt(&b), Err(MadtError::BadChecksum));
        let mut b = make_madt();
        b[0] = b'X';
        // Fix checksum so signature is the failing check.
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_madt(&b), Err(MadtError::BadSignature));
        assert_eq!(parse_madt(&make_madt()[..20]), Err(MadtError::TooShort));
    }

    #[test]
    fn forged_counts_and_truncated_entries() {
        // Entries past the live count are stale, not routable.
        let mut info = MadtInfo::new();
        info.ioapics[0] = Some(IoApicInfo {
            id: 2,
            address: 0xFEC0_0000,
            gsi_base: 0,
        });
        info.ioapic_count = 0;
        assert_eq!(info.ioapic_for_gsi(0), None);
        info.overrides[0] = Some(IrqOverride {
            source_irq: 0,
            gsi: 99,
            polarity: Polarity::ActiveLow,
            trigger: Trigger::Level,
        });
        assert_eq!(info.gsi_for_isa_irq(0).unwrap().0, 0);
        // Truncated IOAPIC entry (len 8 < 12) is an error.
        let mut b = make_madt();
        b[53] = 8; // IOAPIC entry length
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_madt(&b), Err(MadtError::BadEntry));
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    fn madt(entries: &[(u8, &[u8])]) -> [u8; 256] {
        let mut b = [0u8; 256];
        let total = 44 + entries.iter().map(|(_, e)| e.len()).sum::<usize>();
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for (_, e) in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b[..total].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn ioapic(id: u8, addr: u32, gsi: u32) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = id;
        e[4..8].copy_from_slice(&addr.to_le_bytes());
        e[8..12].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn override_irq(src: u8, gsi: u32) -> [u8; 10] {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[3] = src;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    #[test]
    fn madt_duplicate_ioapic_and_override_rejected() {
        // Same GSI base twice: ioapic_for_gsi would pick the last,
        // silently rerouting IRQs to a second (forged) IOAPIC.
        let a = ioapic(2, 0xFEC0_0000, 0);
        let c = ioapic(3, 0xFEC1_0000, 0);
        let b = madt(&[(1, &a), (1, &c)]);
        let len = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
        assert_eq!(parse_madt(&b[..len]), Err(MadtError::BadEntry));
        // Same IOAPIC address claimed by two entries.
        let c = ioapic(3, 0xFEC0_0000, 24);
        let b = madt(&[(1, &a), (1, &c)]);
        let len = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
        assert_eq!(parse_madt(&b[..len]), Err(MadtError::BadEntry));
        // Duplicate ISA override source: first-wins vs last-wins
        // ambiguity for IRQ routing.
        let o1 = override_irq(1, 5);
        let o2 = override_irq(1, 9);
        let b = madt(&[(1, &a), (2, &o1), (2, &o2)]);
        let len = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
        assert_eq!(parse_madt(&b[..len]), Err(MadtError::BadEntry));
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build(entries: &[&[u8]]) -> Vec<u8> {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = std::vec![0u8; total];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn lapic(uid: u8, id: u8) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4] = 1;
        e
    }
    fn ioapic(id: u8, addr: u32, gsi: u32) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = id;
        e[4..8].copy_from_slice(&addr.to_le_bytes());
        e[8..12].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn override_irq(bus: u8, src: u8, gsi: u32, flags: u16) -> [u8; 10] {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[2] = bus;
        e[3] = src;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e[8..10].copy_from_slice(&flags.to_le_bytes());
        e
    }

    #[test]
    fn madt_capacity_truncation_is_not_false_complete() {
        // 5th IOAPIC / 17th override / 33rd LAPIC used to be
        // silently dropped while parse_madt returned Ok, so the
        // caller routed IRQs (or counted CPUs) from a partial
        // table it believed was complete.
        let ios: Vec<[u8; 12]> = (0..5)
            .map(|i| ioapic(i, 0xFEC0_0000 + i as u32 * 0x1_0000, i as u32 * 24))
            .collect();
        let refs: Vec<&[u8]> = ios.iter().map(|e| &e[..]).collect();
        assert_eq!(parse_madt(&build(&refs)), Err(MadtError::BadEntry));

        let ovs: Vec<[u8; 10]> = (0..17)
            .map(|i| override_irq(0, (i % 16) as u8, i as u32, 0))
            .collect();
        // 17 overrides cannot all be distinct ISA sources; the
        // duplicate/capacity error must fire either way, not Ok.
        let refs: Vec<&[u8]> = ovs.iter().map(|e| &e[..]).collect();
        assert_eq!(parse_madt(&build(&refs)), Err(MadtError::BadEntry));

        let laps: Vec<[u8; 8]> = (0..33).map(|i| lapic(i as u8, i as u8)).collect();
        let refs: Vec<&[u8]> = laps.iter().map(|e| &e[..]).collect();
        assert_eq!(parse_madt(&build(&refs)), Err(MadtError::BadEntry));
    }

    #[test]
    fn madt_ambiguous_and_reserved_entries_rejected() {
        // Duplicate LAPIC id: two CPUs claiming one APIC id.
        let a = lapic(0, 3);
        let b = lapic(1, 3);
        assert_eq!(parse_madt(&build(&[&a, &b])), Err(MadtError::BadEntry));
        // Duplicate IOAPIC id at different addresses/GSI bases.
        let a = ioapic(2, 0xFEC0_0000, 0);
        let b = ioapic(2, 0xFEC1_0000, 24);
        assert_eq!(parse_madt(&build(&[&a, &b])), Err(MadtError::BadEntry));
        // Second LAPIC address override: last-wins ambiguity.
        let mut o1 = [0u8; 12];
        o1[0] = 5;
        o1[1] = 12;
        o1[4..12].copy_from_slice(&0xFEE0_0000u64.to_le_bytes());
        let mut o2 = o1;
        o2[4..12].copy_from_slice(&0xFEE1_0000u64.to_le_bytes());
        assert_eq!(parse_madt(&build(&[&o1, &o2])), Err(MadtError::BadEntry));
        // Non-ISA bus override must not reroute an ISA IRQ.
        let o = override_irq(1, 1, 9, 0);
        assert_eq!(parse_madt(&build(&[&o])), Err(MadtError::BadEntry));
        // Source IRQ beyond the ISA range is not an ISA override.
        let o = override_irq(0, 200, 9, 0);
        assert_eq!(parse_madt(&build(&[&o])), Err(MadtError::BadEntry));
        // Reserved polarity/trigger encodings (2) are not the
        // bus default; guessing active-high/edge misroutes.
        let o = override_irq(0, 1, 9, 2);
        assert_eq!(parse_madt(&build(&[&o])), Err(MadtError::BadEntry));
        let o = override_irq(0, 1, 9, 2 << 2);
        assert_eq!(parse_madt(&build(&[&o])), Err(MadtError::BadEntry));
        // The defined encodings still parse (with a CPU and an
        // IOAPIC owning GSI 16, as cross-entry validation needs;
        // GSI 9 would collide IRQ9's identity wiring).
        let o = override_irq(0, 1, 16, 3 | (3 << 2));
        let cpu = lapic(0, 0);
        let io = ioapic(2, 0xFEC0_0000, 0);
        let info = parse_madt(&build(&[&cpu, &io, &o])).unwrap();
        assert_eq!(
            info.gsi_for_isa_irq(1),
            Some((16, Polarity::ActiveLow, Trigger::Level))
        );
    }

    #[test]
    fn exception_vectors_never_programmed_as_irqs() {
        // Vectors 0..32 are CPU exceptions; delivering a timer or
        // IOAPIC interrupt there aliases an exception handler.
        assert_eq!(svr_value(0), 0);
        assert_eq!(svr_value(31), 0);
        assert_eq!(svr_value(0xFF), 0x1FF);
        assert!(lvt_timer_value(14, true, false) & LVT_MASKED != 0);
        assert!(lvt_timer_value(0x20, true, false) & LVT_MASKED == 0);
        let (low, _) = ioapic_redir_entry(8, 0, Polarity::ActiveHigh, Trigger::Edge, false);
        assert!(low & LVT_MASKED != 0);
        let (low, _) = ioapic_redir_entry(0x21, 0, Polarity::ActiveHigh, Trigger::Edge, false);
        assert!(low & LVT_MASKED == 0);
    }

    #[test]
    fn seeded_madt_mutations_never_panic() {
        // Deterministic xorshift corpus: mutate a valid table,
        // fix the checksum half the time (so mutations reach the
        // entry walk), and require Ok-with-consistent-counts or
        // Err — never a panic or counts past capacity.
        let a = lapic(0, 0);
        let io = ioapic(2, 0xFEC0_0000, 0);
        let ov = override_irq(0, 0, 2, 0);
        let seed_table = build(&[&a, &io, &ov]);
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..4000 {
            let mut b = seed_table.clone();
            for _ in 0..(next() % 4 + 1) {
                let pos = (next() as usize) % b.len();
                b[pos] = next() as u8;
            }
            if i % 2 == 0 && b.len() > 9 {
                b[9] = 0;
                let s: u8 = b.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
                b[9] = 0u8.wrapping_sub(s);
            }
            if let Ok(info) = parse_madt(&b) {
                assert!(info.ioapic_count <= info.ioapics.len());
                assert!(info.override_count <= info.overrides.len());
                assert!(info.lapic_count <= info.lapic_ids.len());
                assert!(info.lapic_enabled_count <= info.lapic_count);
                assert!(info.lapic_address != 0 && info.lapic_address % 4096 == 0);
            }
            // Truncations at every length class.
            let cut = (next() as usize) % (seed_table.len() + 1);
            let _ = parse_madt(&seed_table[..cut]);
        }
    }
}

#[cfg(test)]
mod cross_entry_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build(entries: &[&[u8]]) -> Vec<u8> {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = std::vec![0u8; total];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn lapic(uid: u8, id: u8, flags: u32) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4..8].copy_from_slice(&flags.to_le_bytes());
        e
    }
    fn ioapic(id: u8, addr: u32, gsi: u32) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = id;
        e[4..8].copy_from_slice(&addr.to_le_bytes());
        e[8..12].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn override_irq(src: u8, gsi: u32) -> [u8; 10] {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[3] = src;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn x2apic(id: u32, uid: u32, flags: u32) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0] = 9;
        e[1] = 16;
        e[4..8].copy_from_slice(&id.to_le_bytes());
        e[8..12].copy_from_slice(&flags.to_le_bytes());
        e[12..16].copy_from_slice(&uid.to_le_bytes());
        e
    }

    #[test]
    fn cross_entry_aliasing_rejected() {
        let cpu = lapic(0, 0, 1);
        // IOAPIC page == LAPIC page.
        let io = ioapic(2, 0xFEE0_0000, 0);
        assert_eq!(parse_madt(&build(&[&cpu, &io])), Err(MadtError::BadEntry));
        // Overlapping GSI ranges (bases 0 and 8, 24-pin model).
        let a = ioapic(2, 0xFEC0_0000, 0);
        let b = ioapic(3, 0xFEC1_0000, 8);
        assert_eq!(
            parse_madt(&build(&[&cpu, &a, &b])),
            Err(MadtError::BadEntry)
        );
        // Ownerless override (GSI beyond every IOAPIC, and with
        // no IOAPIC at all).
        let o = override_irq(1, 0xFFFF_FFFF);
        assert_eq!(
            parse_madt(&build(&[&cpu, &a, &o])),
            Err(MadtError::BadEntry)
        );
        let o = override_irq(1, 1);
        assert_eq!(parse_madt(&build(&[&cpu, &o])), Err(MadtError::BadEntry));
        // No enabled CPU: empty and all-disabled inventories.
        assert_eq!(parse_madt(&build(&[&a])), Err(MadtError::BadEntry));
        let off = lapic(0, 0, 0);
        assert_eq!(parse_madt(&build(&[&off, &a])), Err(MadtError::BadEntry));
        // Duplicate processor UID across entries.
        let c1 = lapic(7, 0, 1);
        let c2 = lapic(7, 1, 1);
        assert_eq!(
            parse_madt(&build(&[&c1, &c2, &a])),
            Err(MadtError::BadEntry)
        );
        // Truncated known entry (x2APIC len 2) is not skipped.
        let t = [9u8, 2];
        assert_eq!(
            parse_madt(&build(&[&cpu, &a, &t])),
            Err(MadtError::BadEntry)
        );
    }

    #[test]
    fn x2apic_only_table_is_explicit_inventory() {
        let io = ioapic(2, 0xFEC0_0000, 0);
        let x = x2apic(300, 0, 1);
        let info = parse_madt(&build(&[&x, &io])).unwrap();
        assert_eq!(info.x2apic_count, 1);
        assert_eq!(info.x2apic_ids[0], 300);
        assert_eq!(info.enabled_cpu_count(), 1);
        assert_eq!(info.lapic_count, 0);
    }

    #[test]
    fn encoder_bounds() {
        assert_eq!(svr_value(0x20), 0); // low nibble must be 1111
        assert_eq!(svr_value(0x2F), 0x12F);
        assert_eq!(x2apic_msr(lapic_reg::EOI), Some(0x80B));
        assert_eq!(x2apic_msr(0x21), None);
        assert_eq!(ioapic_version(0x0017_0020), (0x20, 0x17));
        assert_eq!(timer_initial_for_hz(625_000, 10_000, 1_000_000), None);
        assert_eq!(timer_initial_for_hz(625_000, 10_000, 10_000), Some(6_250));
        let info = MadtInfo::new();
        assert_eq!(info.gsi_for_isa_irq(200), None);
        assert_eq!(info.pin_for_gsi(1, 23), None); // no IOAPICs
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    fn parse(entries: &[&[u8]]) -> Result<MadtInfo, MadtError> {
        let len = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let sum: u8 = b[..len].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        parse_madt(&b[..len])
    }
    fn lapic(uid: u8, id: u8) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[0] = 0;
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4..8].copy_from_slice(&1u32.to_le_bytes());
        e
    }
    fn ioapic() -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e
    }
    #[test]
    fn duplicate_apic_id_across_lapic_and_x2apic_rejected() {
        let mut x = [0u8; 16];
        x[0] = 9;
        x[1] = 16;
        x[4..8].copy_from_slice(&0u32.to_le_bytes()); // same APIC id 0
        x[8..12].copy_from_slice(&1u32.to_le_bytes());
        x[12..16].copy_from_slice(&1u32.to_le_bytes()); // different UID
        assert!(parse(&[&lapic(0, 0), &ioapic(), &x]).is_err());
    }
    #[test]
    fn nmi_entries_validated() {
        // LAPIC NMI with LINT pin 2 (only 0/1 exist).
        let mut nmi = [0u8; 6];
        nmi[0] = 4;
        nmi[1] = 6;
        nmi[2] = 0;
        nmi[5] = 2;
        assert!(parse(&[&lapic(0, 0), &ioapic(), &nmi]).is_err());
        // LAPIC NMI naming a processor UID that does not exist.
        let mut nmi = [0u8; 6];
        nmi[0] = 4;
        nmi[1] = 6;
        nmi[2] = 99;
        nmi[5] = 1;
        assert!(parse(&[&lapic(0, 0), &ioapic(), &nmi]).is_err());
        // NMI source with reserved polarity value 2.
        let mut src = [0u8; 8];
        src[0] = 3;
        src[1] = 8;
        src[2..4].copy_from_slice(&2u16.to_le_bytes());
        src[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert!(parse(&[&lapic(0, 0), &ioapic(), &src]).is_err());
        // NMI source GSI no IOAPIC owns.
        let mut src = [0u8; 8];
        src[0] = 3;
        src[1] = 8;
        src[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert!(parse(&[&lapic(0, 0), &ioapic(), &src]).is_err());
        // x2APIC NMI for unknown UID.
        let mut xn = [0u8; 12];
        xn[0] = 10;
        xn[1] = 12;
        xn[4..8].copy_from_slice(&99u32.to_le_bytes()); // UID
        xn[8] = 1; // LINT
        assert!(parse(&[&lapic(0, 0), &ioapic(), &xn]).is_err());
    }
    #[test]
    fn reserved_fields_rejected_and_enabled_count_clamped() {
        let mut io = ioapic();
        io[3] = 1; // reserved byte
        assert!(parse(&[&lapic(0, 0), &io]).is_err());
        let mut info = MadtInfo::new();
        info.lapic_enabled_count = usize::MAX;
        info.x2apic_enabled_count = usize::MAX;
        // Enabled counts clamp to the inventoried counts (both
        // zero here), not merely to capacity: proof28.
        assert_eq!(info.enabled_cpu_count(), 0);
    }
}

#[cfg(test)]
mod proof3_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build(entries: &[&[u8]]) -> Vec<u8> {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = std::vec![0u8; total];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn lapic(uid: u8, id: u8) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4] = 1;
        e
    }
    fn ioapic() -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e
    }
    fn lapic_nmi(uid: u8, flags: u16, lint: u8) -> [u8; 6] {
        let mut e = [0u8; 6];
        e[0] = 4;
        e[1] = 6;
        e[2] = uid;
        e[3..5].copy_from_slice(&flags.to_le_bytes());
        e[5] = lint;
        e
    }
    fn x2apic_nmi(uid: u32, flags: u16, lint: u8) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 10;
        e[1] = 12;
        e[2..4].copy_from_slice(&flags.to_le_bytes());
        e[4..8].copy_from_slice(&uid.to_le_bytes());
        e[8] = lint;
        e
    }

    #[test]
    fn x2apic_nmi_uid_ff_is_not_the_all_sentinel() {
        // 0xFF = all processors is the LAPIC-form sentinel only; an
        // x2APIC NMI naming UID 0xFF with no such processor is bogus.
        let b = build(&[&lapic(0, 0), &ioapic(), &x2apic_nmi(0xFF, 0, 1)]);
        assert_eq!(parse_madt(&b), Err(MadtError::BadEntry));
        // The LAPIC form with 0xFF remains valid.
        let b = build(&[&lapic(0, 0), &ioapic(), &lapic_nmi(0xFF, 0, 1)]);
        assert!(parse_madt(&b).is_ok());
    }

    #[test]
    fn duplicate_conflicting_nmi_entries_rejected() {
        let b = build(&[
            &lapic(0, 0),
            &ioapic(),
            &lapic_nmi(0, 0, 1),
            &lapic_nmi(0, 0b1101, 1),
        ]);
        assert_eq!(parse_madt(&b), Err(MadtError::BadEntry));
    }

    #[test]
    fn x2apic_msr_rejects_reserved_offsets() {
        assert_eq!(x2apic_msr(0x00), None);
        assert_eq!(x2apic_msr(0x40), None);
        assert_eq!(x2apic_msr(0xC0), None);
        assert_eq!(x2apic_msr(lapic_reg::EOI), Some(0x80B));
        assert_eq!(x2apic_msr(lapic_reg::ID), Some(0x802));
        assert_eq!(x2apic_msr(lapic_reg::TIMER_DIVIDE), Some(0x83E));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    fn build(entries: &[&[u8]]) -> ([u8; 256], usize) {
        let mut b = [0u8; 256];
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b[..total].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        (b, total)
    }
    fn lapic() -> [u8; 8] {
        [0, 8, 0, 0, 1, 0, 0, 0]
    }
    fn ioapic(gsi_base: u32) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e[8..12].copy_from_slice(&gsi_base.to_le_bytes());
        e
    }

    #[test]
    fn madt_ioapic_gsi_range_must_not_wrap() {
        let (b, n) = build(&[&lapic(), &ioapic(0)]);
        assert!(parse_madt(&b[..n]).is_ok(), "valid MADT");
        // Unknown entry types stay skippable (future tables).
        let (b, n) = build(&[&lapic(), &ioapic(0), &[0x7F, 4, 0, 0]]);
        assert!(parse_madt(&b[..n]).is_ok(), "unknown entry skipped");
        // A GSI base whose 24-pin range wraps past u32::MAX
        // makes pin ownership arithmetic wrap with it.
        let (b, n) = build(&[&lapic(), &ioapic(0xFFFF_FFF0)]);
        assert_eq!(parse_madt(&b[..n]), Err(MadtError::BadEntry));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn build(entries: &[&[u8]]) -> ([u8; 512], usize) {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = [0u8; 512];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&1u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b[..total].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        (b, total)
    }
    fn check(entries: &[&[u8]]) -> Result<MadtInfo, MadtError> {
        let (b, n) = build(entries);
        parse_madt(&b[..n])
    }
    fn lapic(uid: u8, id: u8) -> [u8; 8] {
        [0, 8, uid, id, 1, 0, 0, 0]
    }
    fn ioapic() -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e
    }
    fn override_(irq: u8, gsi: u32) -> [u8; 10] {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[3] = irq;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn nmi_source(gsi: u32) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[0] = 3;
        e[1] = 8;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn lapic_nmi(uid: u8, lint: u8) -> [u8; 6] {
        [4, 6, uid, 0, 0, lint]
    }

    #[test]
    fn proof15_madt_entry_and_gsi_strictness() {
        assert!(check(&[&lapic(0, 0), &ioapic()]).is_ok(), "valid");
        // Oversized known entry: trailing bytes nobody walks.
        let mut big = [0u8; 16];
        big[..8].copy_from_slice(&lapic(0, 0));
        big[1] = 16;
        big[15] = 0xFF;
        assert_eq!(
            check(&[&big, &ioapic()]),
            Err(MadtError::BadEntry),
            "oversized LAPIC entry"
        );
        // Two ISA IRQs overridden onto one GSI pin.
        assert_eq!(
            check(&[&lapic(0, 0), &ioapic(), &override_(0, 2), &override_(1, 2)]),
            Err(MadtError::BadEntry),
            "duplicate override GSI"
        );
        // NMI source on a pin an override already claims.
        assert_eq!(
            check(&[&lapic(0, 0), &ioapic(), &override_(0, 2), &nmi_source(2)]),
            Err(MadtError::BadEntry),
            "NMI/override GSI collision"
        );
        // LAPIC NMI for all processors plus a specific one on the
        // same LINT: conflicting programming.
        assert_eq!(
            check(&[
                &lapic(0, 0),
                &ioapic(),
                &lapic_nmi(0xFF, 1),
                &lapic_nmi(0, 1)
            ]),
            Err(MadtError::BadEntry),
            "all+specific LAPIC NMI"
        );
        // No IOAPIC: IRQ routing inventory is empty, not ready.
        assert_eq!(
            check(&[&lapic(0, 0)]),
            Err(MadtError::BadEntry),
            "no IOAPIC"
        );
        // A GIC entry (type 11) in an x86 APIC table is a mixed/
        // forged inventory, not a skippable unknown.
        assert_eq!(
            check(&[&lapic(0, 0), &ioapic(), &[11, 8, 0, 0, 0, 0, 0, 0]]),
            Err(MadtError::BadEntry),
            "GIC entry"
        );
        // Control bytes in the OEM id: log injection, not identity.
        let (mut b, n) = build(&[&lapic(0, 0), &ioapic()]);
        b[10] = 0x01;
        b[9] = 0;
        let s: u8 = b[..n].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        assert!(parse_madt(&b[..n]).is_err(), "control OEM id");
    }

    #[test]
    fn proof15_x2apic_nmi_all_sentinel() {
        // x2APIC processor (uid 7) + x2APIC NMI naming
        // 0xFFFFFFFF = all processors: a real encoding.
        let mut cpu = [0u8; 16];
        cpu[0] = 9;
        cpu[1] = 16;
        cpu[4..8].copy_from_slice(&300u32.to_le_bytes());
        cpu[8..12].copy_from_slice(&1u32.to_le_bytes());
        cpu[12..16].copy_from_slice(&7u32.to_le_bytes());
        let mut nmi = [0u8; 12];
        nmi[0] = 10;
        nmi[1] = 12;
        nmi[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nmi[8] = 1;
        assert!(
            check(&[&cpu, &ioapic(), &nmi]).is_ok(),
            "x2APIC NMI all-sentinel refused"
        );
        // All + specific on the same LINT still conflicts.
        let mut nmi2 = nmi;
        nmi2[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            check(&[&cpu, &ioapic(), &nmi, &nmi2]),
            Err(MadtError::BadEntry),
            "x2 all+specific NMI"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build(entries: &[&[u8]]) -> Vec<u8> {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = std::vec![0u8; total];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn lapic(uid: u8, id: u8, flags: u32) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4..8].copy_from_slice(&flags.to_le_bytes());
        e
    }
    fn x2apic(id: u32, uid: u32, flags: u32) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0] = 9;
        e[1] = 16;
        e[4..8].copy_from_slice(&id.to_le_bytes());
        e[8..12].copy_from_slice(&flags.to_le_bytes());
        e[12..16].copy_from_slice(&uid.to_le_bytes());
        e
    }
    fn ioapic() -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e
    }
    fn override_irq(src: u8, gsi: u32) -> [u8; 10] {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[3] = src;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn nmi_source(gsi: u32) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[0] = 3;
        e[1] = 8;
        e[4..8].copy_from_slice(&gsi.to_le_bytes());
        e
    }
    fn lapic_nmi(uid: u8) -> [u8; 6] {
        let mut e = [0u8; 6];
        e[0] = 4;
        e[1] = 6;
        e[2] = uid;
        e[5] = 1;
        e
    }
    fn x2_nmi(uid: u32) -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 10;
        e[1] = 12;
        e[4..8].copy_from_slice(&uid.to_le_bytes());
        e[8] = 1;
        e
    }

    #[test]
    fn override_or_nmi_gsi_colliding_identity_irq_rejected() {
        let cpu = lapic(0, 0, 1);
        let io = ioapic();
        // IRQ0 rerouted onto GSI1 while IRQ1 keeps identity
        // wiring: one pin, two ISA sources.
        let o = override_irq(0, 1);
        assert_eq!(
            parse_madt(&build(&[&cpu, &io, &o])),
            Err(MadtError::BadEntry)
        );
        // Classic IRQ0 -> GSI2 is fine: IRQ2 is the cascade,
        // not a device IRQ with identity wiring to collide.
        let o = override_irq(0, 2);
        assert!(parse_madt(&build(&[&cpu, &io, &o])).is_ok());
        // Vacating the identity pin first makes it claimable.
        let o1 = override_irq(0, 1);
        let o2 = override_irq(1, 16);
        assert!(parse_madt(&build(&[&cpu, &io, &o1, &o2])).is_ok());
        // NMI source on the keyboard's identity pin, and the
        // same pin vacated by an override.
        let n = nmi_source(1);
        assert_eq!(
            parse_madt(&build(&[&cpu, &io, &n])),
            Err(MadtError::BadEntry)
        );
        assert!(parse_madt(&build(&[&cpu, &io, &o2, &n])).is_ok());
        let n = nmi_source(16);
        assert!(parse_madt(&build(&[&cpu, &io, &n])).is_ok());
    }

    #[test]
    fn nmi_naming_disabled_or_absent_form_processor_rejected() {
        let io = ioapic();
        // LAPIC NMI for a disabled processor (another CPU is
        // enabled, so the inventory itself is schedulable).
        let on = lapic(0, 0, 1);
        let off = lapic(1, 1, 0);
        let n = lapic_nmi(1);
        assert_eq!(
            parse_madt(&build(&[&on, &off, &io, &n])),
            Err(MadtError::BadEntry)
        );
        let n = lapic_nmi(0);
        assert!(parse_madt(&build(&[&on, &off, &io, &n])).is_ok());
        // All-processors sentinel of a form with no enabled
        // processor of that form names nobody.
        let x = x2apic(300, 7, 1);
        let n = lapic_nmi(0xFF);
        assert_eq!(parse_madt(&build(&[&x, &io, &n])), Err(MadtError::BadEntry));
        let n = x2_nmi(0xFFFF_FFFF);
        assert_eq!(
            parse_madt(&build(&[&on, &io, &n])),
            Err(MadtError::BadEntry)
        );
        // x2APIC NMI for a disabled x2APIC processor.
        let xoff = x2apic(301, 8, 0);
        let n = x2_nmi(8);
        assert_eq!(
            parse_madt(&build(&[&x, &xoff, &io, &n])),
            Err(MadtError::BadEntry)
        );
        let n = x2_nmi(7);
        assert!(parse_madt(&build(&[&x, &xoff, &io, &n])).is_ok());
    }
}

#[cfg(test)]
mod proof28_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn build(entries: &[&[u8]]) -> Vec<u8> {
        let total = 44 + entries.iter().map(|e| e.len()).sum::<usize>();
        let mut b = std::vec![0u8; total];
        b[0..4].copy_from_slice(b"APIC");
        b[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        b[8] = 5;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let mut off = 44;
        for e in entries {
            b[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        b
    }
    fn lapic(uid: u8, id: u8) -> [u8; 8] {
        let mut e = [0u8; 8];
        e[1] = 8;
        e[2] = uid;
        e[3] = id;
        e[4..8].copy_from_slice(&1u32.to_le_bytes());
        e
    }
    fn x2apic(id: u32, uid: u32) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0] = 9;
        e[1] = 16;
        e[4..8].copy_from_slice(&id.to_le_bytes());
        e[8..12].copy_from_slice(&1u32.to_le_bytes());
        e[12..16].copy_from_slice(&uid.to_le_bytes());
        e
    }
    fn ioapic() -> [u8; 12] {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = 2;
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e
    }

    #[test]
    fn proof28_sentinel_processor_ids_and_uids_rejected() {
        let io = ioapic();
        // 0xFF is the xAPIC broadcast/reserved id and the LAPIC
        // NMI all-processors UID sentinel: neither can name one
        // schedulable processor.
        assert_eq!(
            parse_madt(&build(&[&lapic(0, 0xFF), &io])),
            Err(MadtError::BadEntry),
            "lapic id 0xFF"
        );
        assert_eq!(
            parse_madt(&build(&[&lapic(0xFF, 0), &io])),
            Err(MadtError::BadEntry),
            "lapic uid 0xFF"
        );
        // Same for the x2APIC form's 0xFFFF_FFFF sentinel.
        assert_eq!(
            parse_madt(&build(&[&x2apic(0xFFFF_FFFF, 7), &io])),
            Err(MadtError::BadEntry),
            "x2apic id sentinel"
        );
        assert_eq!(
            parse_madt(&build(&[&x2apic(300, 0xFFFF_FFFF), &io])),
            Err(MadtError::BadEntry),
            "x2apic uid sentinel"
        );
        assert!(parse_madt(&build(&[&lapic(0, 0), &io])).is_ok());
        assert!(parse_madt(&build(&[&x2apic(300, 7), &io])).is_ok());
    }

    #[test]
    fn proof28_enabled_cpu_count_cannot_exceed_inventory() {
        // Pub fields: enabled counts past the inventoried
        // processor counts invent CPUs that were never listed.
        let mut info = MadtInfo::new();
        info.lapic_count = 1;
        info.lapic_enabled_count = 32;
        info.x2apic_count = 0;
        info.x2apic_enabled_count = 32;
        assert_eq!(info.enabled_cpu_count(), 1);
    }

    #[test]
    fn proof28_timer_calibration_rate_must_be_plausible() {
        // 10,000 LAPIC ticks in one microsecond is a 10 GHz
        // timer clock: a broken calibration read, not a rate to
        // program a periodic timer from.
        assert_eq!(timer_initial_for_hz(10_000, 1, 100), None);
        assert_eq!(timer_initial_for_hz(625_000, 10_000, 100), Some(625_000));
    }

    #[test]
    fn proof28_reserved_vectors_and_broadcast_dest_masked() {
        // 0x80 is the ring-3 syscall gate, 0xFE the APIC error
        // vector, 0xFF the spurious vector: a timer/IOAPIC entry
        // delivering one aliases that handler.
        for v in [0x80u8, 0xFE, 0xFF] {
            assert!(
                lvt_timer_value(v, true, false) & LVT_MASKED != 0,
                "lvt {v:#x}"
            );
            let (low, _) = ioapic_redir_entry(v, 0, Polarity::ActiveHigh, Trigger::Edge, false);
            assert!(low & (1 << 16) != 0, "redir {v:#x}");
        }
        // Destination 0xFF is broadcast, not one LAPIC.
        let (low, _) = ioapic_redir_entry(0x21, 0xFF, Polarity::ActiveHigh, Trigger::Edge, false);
        assert!(low & (1 << 16) != 0, "broadcast dest");
        assert!(lvt_timer_value(0x20, true, false) & LVT_MASKED == 0);
        let (low, _) = ioapic_redir_entry(0x21, 0, Polarity::ActiveHigh, Trigger::Edge, false);
        assert!(low & (1 << 16) == 0);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_ioapic_version_reserved_bits_and_zero_version() {
        // Reserved bits set, or a zero version, is not a real
        // IOAPIC version register: pin counts decoded from it
        // must not route GSIs. (0, 0) is the refuse value.
        assert_eq!(ioapic_version(0x0017_0020), (0x20, 0x17));
        assert_eq!(ioapic_version(0xFF17_0020), (0, 0));
        assert_eq!(ioapic_version(0x0017_FF20), (0, 0));
        assert_eq!(ioapic_version(0x0017_0000), (0, 0));
    }
}
