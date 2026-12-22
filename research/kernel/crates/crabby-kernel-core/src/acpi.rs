//! ACPI table header parsing (RSDP, XSDT) from byte slices.
//!
//! Parsing only, from slices the caller provides: the boot crate will
//! eventually hand us the RSDP physical address from the UEFI config
//! table, and turning physical addresses into slices is the hardware
//! shell's job (identity-mapped firmware paging makes it a cast
//! today; our own paging will need a phys-to-virt story tomorrow).
//! Checksums are always verified: ACPI tables in the wild are
//! occasionally corrupt, and trusting one blindly is how kernels
//! chase ghosts.
//!
//! Explicitly NOT here: the AML interpreter. DSDT/SSDT bytecode
//! interpretation is required for real power management, PCI IRQ
//! routing, and embedded controllers, and writing one is a project
//! in itself (see docs/DRIVERS.md); this prototype does not pretend
//! otherwise.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rsdp {
    /// ACPI revision (0 = 1.0, 2+ = 2.0+).
    pub revision: u8,
    /// 32-bit RSDT address (always present).
    pub rsdt_addr: u32,
    /// 64-bit XSDT address (ACPI 2.0+ only).
    pub xsdt_addr: Option<u64>,
    pub oem_id: [u8; 6],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpiError {
    TooShort,
    BadSignature,
    BadChecksum,
    BadLength,
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Parse an RSDP from the start of `bytes` (at least 20 bytes for
/// ACPI 1.0, 36 for 2.0+).
pub fn parse_rsdp(bytes: &[u8]) -> Result<Rsdp, AcpiError> {
    if bytes.len() < 20 {
        return Err(AcpiError::TooShort);
    }
    if &bytes[0..8] != b"RSD PTR " {
        return Err(AcpiError::BadSignature);
    }
    if !checksum_ok(&bytes[0..20]) {
        return Err(AcpiError::BadChecksum);
    }
    let revision = bytes[15];
    // Revision 1 is undefined (0 = ACPI 1.0, 2 = ACPI 2.0+;
    // no later RSDP revision is defined): treating an unknown
    // revision as 2.0 would parse a layout we do not know.
    if revision == 1 || revision > 2 {
        return Err(AcpiError::BadLength);
    }
    let rsdt_addr = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    if rsdt_addr == 0 || rsdt_addr % 4 != 0 {
        // The shell dereferences this address; 0 is not a table
        // and SDTs are at least 4-byte aligned.
        return Err(AcpiError::BadLength);
    }
    // OEM id is a printable label; control bytes are log
    // injection material, not firmware identity.
    if bytes[9..15]
        .iter()
        .any(|&b| b != 0 && !(0x20..=0x7E).contains(&b))
    {
        return Err(AcpiError::BadSignature);
    }
    let mut oem_id = [0u8; 6];
    oem_id.copy_from_slice(&bytes[9..15]);
    let xsdt_addr = if revision >= 2 {
        if bytes.len() < 36 {
            return Err(AcpiError::TooShort);
        }
        let length = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
        // Revision-2 RSDP is exactly 36 bytes, reserved
        // bytes 33..36 zero; a longer claim is another layout.
        if length != 36 || length > bytes.len() || bytes[33..36].iter().any(|&b| b != 0) {
            return Err(AcpiError::BadLength);
        }
        if !checksum_ok(&bytes[0..length]) {
            return Err(AcpiError::BadChecksum);
        }
        let xsdt = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        if xsdt == 0 || xsdt % 4 != 0 || xsdt >= (1 << 52) || xsdt == rsdt_addr as u64 {
            // RSDT and XSDT are different tables (4- vs 8-byte
            // entries); one address cannot be both.
            return Err(AcpiError::BadLength);
        }
        Some(xsdt)
    } else {
        None
    };
    Ok(Rsdp {
        revision,
        rsdt_addr,
        xsdt_addr,
        oem_id,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub oem_id: [u8; 6],
}

/// Parse and checksum-verify a System Description Table header.
/// `bytes` must cover the whole table (`length` bytes).
pub fn parse_sdt(bytes: &[u8]) -> Result<SdtHeader, AcpiError> {
    if bytes.len() < 36 {
        return Err(AcpiError::TooShort);
    }
    let length = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if (length as usize) < 36 || (length as usize) > bytes.len() {
        return Err(AcpiError::BadLength);
    }
    if !checksum_ok(&bytes[..length as usize]) {
        return Err(AcpiError::BadChecksum);
    }
    // Signature is a printable ASCII label; OEM id likewise,
    // zero-padding aside.
    if bytes[0..4].iter().any(|&b| !(0x20..=0x7E).contains(&b))
        || bytes[10..16]
            .iter()
            .any(|&b| b != 0 && !(0x20..=0x7E).contains(&b))
        // OEM table id (16..24) and creator id (28..32) are
        // printable labels too, zero padding aside.
        || bytes[16..24]
            .iter()
            .any(|&b| b != 0 && !(0x20..=0x7E).contains(&b))
        || bytes[28..32]
            .iter()
            .any(|&b| b != 0 && !(0x20..=0x7E).contains(&b))
    {
        return Err(AcpiError::BadSignature);
    }
    let mut signature = [0u8; 4];
    signature.copy_from_slice(&bytes[0..4]);
    let mut oem_id = [0u8; 6];
    oem_id.copy_from_slice(&bytes[10..16]);
    Ok(SdtHeader {
        signature,
        length,
        revision: bytes[8],
        oem_id,
    })
}

/// Entry count of an XSDT (8-byte pointers after the 36-byte
/// header). A length that is not a whole number of entries is a
/// malformed table: count 0 rather than a partial inventory.
/// Real XSDT/RSDT tables name at most a few dozen tables. The
/// cap also bounds the per-entry checksum verification in
/// `xsdt_entry`/`rsdt_entry`: without it, enumerating a forged
/// megabyte table re-checksums it per entry (quadratic work
/// from one firmware-supplied length).
const MAX_SDT_ENTRIES: usize = 1024;

pub fn xsdt_entry_count(header: &SdtHeader) -> usize {
    let body = (header.length as usize).saturating_sub(36);
    if &header.signature != b"XSDT" || body % 8 != 0 || body / 8 > MAX_SDT_ENTRIES {
        return 0;
    }
    body / 8
}

/// Read the `i`-th XSDT entry address from the full table bytes.
/// The table checksum is verified here, not left to the caller:
/// an entry is an address the shell will dereference, so a
/// corrupt/forged table, a zero entry, or a misaligned entry
/// yields `None`, never a pointer to chase.
pub fn xsdt_entry(bytes: &[u8], i: usize) -> Option<u64> {
    sdt_entry(bytes, b"XSDT", 8, i)
}

/// Entry count of an RSDT (4-byte pointers after the header);
/// same malformed-length rule as [`xsdt_entry_count`].
pub fn rsdt_entry_count(header: &SdtHeader) -> usize {
    let body = (header.length as usize).saturating_sub(36);
    if &header.signature != b"RSDT" || body % 4 != 0 || body / 4 > MAX_SDT_ENTRIES {
        return 0;
    }
    body / 4
}

/// Read the `i`-th RSDT entry address; checksum-verified and
/// zero/misaligned-filtered like [`xsdt_entry`]. (The shell used
/// to hand-roll this walk; it belongs in core where it is tested.)
pub fn rsdt_entry(bytes: &[u8], i: usize) -> Option<u64> {
    sdt_entry(bytes, b"RSDT", 4, i)
}

fn sdt_entry(bytes: &[u8], signature: &[u8; 4], entry_size: usize, i: usize) -> Option<u64> {
    let header = parse_sdt(bytes).ok()?;
    if &header.signature != signature {
        return None;
    }
    let table_len = header.length as usize;
    if (table_len - 36) % entry_size != 0 || (table_len - 36) / entry_size > MAX_SDT_ENTRIES {
        return None; // trailing partial entry / implausible count
    }
    // Checked: a hostile/huge index must yield None, not overflow.
    // The entry must lie inside the table's own declared length,
    // not merely inside whatever slice the caller handed us
    // (bytes past the table are some other table's data).
    let off = i.checked_mul(entry_size)?.checked_add(36)?;
    let end = off.checked_add(entry_size)?;
    if end > table_len {
        return None;
    }
    let addr = match entry_size {
        8 => u64::from_le_bytes(bytes.get(off..end)?.try_into().unwrap()),
        _ => u32::from_le_bytes(bytes.get(off..end)?.try_into().unwrap()) as u64,
    };
    if addr == 0 || addr % 4 != 0 || addr >= (1 << 52) {
        // Past the 52-bit physical limit there is no table
        // the paging code can map.
        return None;
    }
    // A table listed twice is not two tables: the second
    // occurrence yields nothing to chase/process again.
    for j in 0..i {
        let off = 36 + j * entry_size;
        let prev = match entry_size {
            8 => u64::from_le_bytes(bytes.get(off..off + 8)?.try_into().unwrap()),
            _ => u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().unwrap()) as u64,
        };
        if prev == addr {
            return None;
        }
    }
    Some(addr)
}

// ---- MCFG: PCI Express ECAM windows ----

/// One ECAM window from the ACPI MCFG table: config space for
/// `segment`, buses `start_bus..=end_bus`, memory-mapped at `base`
/// (1 MiB per bus; see `pci::PciAddress::ecam_offset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McfgEntry {
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl McfgEntry {
    pub fn contains(&self, segment: u16, bus: u8) -> bool {
        self.segment == segment && bus >= self.start_bus && bus <= self.end_bus
    }
    /// ECAM window size in bytes.
    pub fn window_bytes(&self) -> u64 {
        // Inverted range (only constructible by hand; parse_mcfg
        // skips those) is an empty window, not an underflow.
        if self.end_bus < self.start_bus {
            return 0;
        }
        ((self.end_bus as u64 - self.start_bus as u64) + 1) << 20
    }
}

/// Parse an MCFG table into `out`; returns the entry count stored
/// (extra entries beyond capacity are counted in the second tuple
/// element as truncated, never silently dropped). The 8 reserved
/// bytes after the 36-byte SDT header precede 16-byte entries:
/// base u64, segment u16, start bus u8, end bus u8, reserved u32.
pub fn parse_mcfg(bytes: &[u8], out: &mut [McfgEntry]) -> Result<(usize, usize), AcpiError> {
    let header = parse_sdt(bytes)?;
    if &header.signature != b"MCFG" {
        return Err(AcpiError::BadSignature);
    }
    let len = header.length as usize;
    // A trailing partial entry is a malformed table, not an
    // entry to silently ignore. The 8 reserved bytes after
    // the header must be zero.
    if len < 44 || (len - 44) % 16 != 0 || bytes[36..44].iter().any(|&b| b != 0) {
        return Err(AcpiError::BadLength);
    }
    let entries = (len - 44) / 16;
    let entry_at = |i: usize| -> McfgEntry {
        let off = 44 + i * 16;
        McfgEntry {
            base: u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
            segment: u16::from_le_bytes(bytes[off + 8..off + 10].try_into().unwrap()),
            start_bus: bytes[off + 10],
            end_bus: bytes[off + 11],
        }
    };
    let basic_ok = |i: usize, e: &McfgEntry| {
        // Per-entry reserved dword must be zero.
        bytes[44 + i * 16 + 12..44 + i * 16 + 16]
            .iter()
            .all(|&b| b == 0)
            && e.end_bus >= e.start_bus
            && e.base != 0
            && e.base.is_multiple_of(1 << 20)
            // Window must not wrap the address space or end
            // past the 52-bit physical limit.
            && e.base
                .checked_add(e.window_bytes())
                .is_some_and(|end| end <= (1 << 52))
    };
    let overlaps = |a: &McfgEntry, b: &McfgEntry| {
        (a.segment == b.segment && a.start_bus <= b.end_bus && b.start_bus <= a.end_bus)
            // Physically overlapping ECAM windows alias one
            // segment's config space as another's.
            || (a.base < b.base + b.window_bytes() && b.base < a.base + a.window_bytes())
    };
    // Validity is decided against every earlier *valid* entry,
    // not only the ones that fit in `out`: with a small output
    // buffer, an entry overlapping a truncated predecessor is
    // still ambiguous and must not inflate the valid count.
    let mut valid_flags = [false; 256];
    if entries > valid_flags.len() {
        // No real MCFG names 257 ECAM windows; refuse rather
        // than track validity in unbounded state.
        return Err(AcpiError::BadLength);
    }
    let mut stored = 0usize;
    let mut valid = 0usize;
    for i in 0..entries {
        let entry = entry_at(i);
        if !basic_ok(i, &entry) || (0..i).any(|j| valid_flags[j] && overlaps(&entry, &entry_at(j)))
        {
            continue; // bogus entry: skip, do not trust the window
        }
        valid_flags[i] = true;
        valid += 1;
        if stored < out.len() {
            out[stored] = entry;
            stored += 1;
        }
    }
    // Truncated = valid entries that did not fit; bogus entries
    // are skipped, not truncation.
    Ok((stored, valid - stored))
}

// ---- GAS, FADT, HPET ----
//
// Roadmap rung 3 (ACPI depth): the Generic Address Structure
// decoder shared by FADT/HPET, FADT ("FACP") parsing, and HPET
// table + capabilities-register decode. FADT/HPET are wired into
// the boot path log-only (parsed and reported; nothing drives
// the fixed PM registers, reset path, or HPET yet, and fresh
// QEMU boot evidence is owed); the capabilities decode is
// core-only. AML interpretation remains the explicit non-goal
// recorded at the top of this file.

/// ACPI Generic Address Structure (12 bytes): where a register
/// lives and how wide an access to it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gas {
    /// 0 = system memory, 1 = system I/O, 2 = PCI config,
    /// 3 = embedded controller, 4 = SMBus, 0x7F = functional
    /// fixed hardware; other values are reserved/OEM.
    pub address_space: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    /// 0 = undefined, 1 = byte, 2 = word, 3 = dword, 4 = qword.
    pub access_size: u8,
    pub address: u64,
}

/// Alias under the name the boot-wiring side introduced.
pub type GenericAddress = Gas;

impl Gas {
    pub fn is_system_memory(&self) -> bool {
        self.address_space == 0
    }
    pub fn is_system_io(&self) -> bool {
        self.address_space == 1
    }
    /// A GAS naming nothing (zero address) is "register absent"
    /// in FADT fields; callers must not dereference it.
    pub fn is_present(&self) -> bool {
        self.address != 0
    }
}

/// Decode a GAS from its 12 table bytes. Rejects encodings that
/// cannot describe a real register access: access size > 4, a
/// bit field wider than 64 bits, or offset+width past 64.
pub fn decode_gas(bytes: &[u8]) -> Option<Gas> {
    if bytes.len() < 12 {
        return None;
    }
    let gas = Gas {
        address_space: bytes[0],
        bit_width: bytes[1],
        bit_offset: bytes[2],
        access_size: bytes[3],
        address: u64::from_le_bytes(bytes[4..12].try_into().unwrap()),
    };
    // Defined address spaces are 0x00..=0x0A, 0x7F (functional
    // fixed hardware) and 0x80..=0xBF (OEM-defined); the rest
    // are reserved encodings, not registers a caller may drive.
    if !(gas.address_space <= 0x0A
        || gas.address_space == 0x7F
        || (0x80..=0xBF).contains(&gas.address_space))
        || gas.access_size > 4
        || gas.bit_width == 0
        || gas.bit_width > 64
        || gas.bit_offset >= 64
        || gas.bit_offset as u16 + gas.bit_width as u16 > 64
    {
        return None;
    }
    // A field starting at or past the encoded access size is
    // unreachable by an access of that size. (The access may
    // legitimately be narrower than the register: PM1 blocks
    // are 32-bit registers accessed as words.)
    let access_bits = [0u16, 8, 16, 32, 64][gas.access_size as usize];
    if access_bits != 0 && gas.bit_offset as u16 >= access_bits {
        return None;
    }
    // System I/O addresses are port numbers (64K space); a
    // system-memory access must be naturally aligned for its
    // encoded width.
    if gas.address_space == 1 {
        // The whole access must fit the 64K port space: a word
        // access at 0xFFFF wraps to port 0.
        let access_bytes = if access_bits == 0 {
            1
        } else {
            (access_bits / 8) as u64
        };
        if gas.address > 0xFFFF || gas.address + access_bytes > 0x1_0000 {
            return None;
        }
    }
    if gas.address_space == 0 && access_bits >= 8 {
        let access_bytes = (access_bits / 8) as u64;
        if gas.address % access_bytes != 0 {
            return None;
        }
    }
    Some(gas)
}

/// Fixed ACPI Description Table fields this kernel can act on
/// without an AML interpreter. 32-bit and X_ (64-bit) forms are
/// resolved the way the spec directs: a non-zero X_ address
/// supersedes the 32-bit one. Fields a short (ACPI 1.0,
/// 116-byte) table does not carry are `None`/zero, never read
/// past the declared length. Both the raw legacy block ports
/// and the resolved GAS forms are kept: the boot log reports
/// the former naming, later rungs should prefer the GAS forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fadt {
    pub revision: u8,
    /// DSDT address (X_DSDT if present and non-zero, else DSDT).
    pub dsdt: u64,
    /// Same resolved DSDT address as `dsdt`.
    pub dsdt_addr: u64,
    /// FACS address (x_firmware_ctrl preferred), 0 when absent.
    pub firmware_ctrl: u64,
    /// FACS address, `None` when firmware provides none.
    pub facs_addr: Option<u64>,
    pub preferred_pm_profile: u8,
    /// System Control Interrupt (IOAPIC/PIC input).
    pub sci_interrupt: u16,
    /// Same SCI value as `sci_interrupt`.
    pub sci_int: u16,
    pub smi_command_port: u32,
    /// Same SMI command port as `smi_command_port`.
    pub smi_cmd_port: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_event_block: u32,
    pub pm1b_event_block: u32,
    pub pm1a_control_block: u32,
    pub pm1b_control_block: u32,
    pub pm_timer_block: u32,
    pub gpe0_block: u32,
    pub gpe1_block: u32,
    pub pm1_event_len: u8,
    pub pm1_control_len: u8,
    pub pm_timer_len: u8,
    /// PM1a event block (X_ form resolved), if present.
    pub pm1a_evt: Option<Gas>,
    pub pm1a_cnt: Option<Gas>,
    pub pm_tmr: Option<Gas>,
    pub pm1_evt_len: u8,
    pub pm1_cnt_len: u8,
    pub pm_tmr_len: u8,
    pub gpe0_blk_len: u8,
    pub gpe1_blk_len: u8,
    pub gpe1_base: u8,
    pub century: u8,
    pub flags: u32,
    /// Present only when the table is long enough and the
    /// RESET_REG_SUP flag (bit 10) is set.
    pub reset_register: Option<Gas>,
    pub reset_value: u8,
    /// Reset register + value as a pair; same data as
    /// `reset_register`/`reset_value`.
    pub reset: Option<(Gas, u8)>,
    /// IAPC boot architecture flags (0 when the table predates
    /// the field; within the 116-byte core, so always read).
    pub iapc_boot_arch: u16,
}

impl Fadt {
    /// HW_REDUCED_ACPI flag (bit 20): no fixed PM registers
    /// (sleep via the sleep control register instead).
    pub fn hw_reduced(&self) -> bool {
        self.flags & (1 << 20) != 0
    }
    /// FADT flags bit 10: reset register is supported.
    pub fn reset_supported(&self) -> bool {
        self.flags & (1 << 10) != 0
    }
    /// IAPC boot-arch bit 1: 8042 PS/2 controller present.
    pub fn has_8042(&self) -> bool {
        self.iapc_boot_arch & (1 << 1) != 0
    }
}

/// An X_ register-block GAS at `off`, resolved against the
/// block length the FADT declares for it. `Ok(None)` when the
/// table does not carry the field or firmware left it zero
/// (legacy form applies). A present-but-bogus X_ form — wrong
/// address space, width disagreeing with the declared block
/// length, non-zero offset, I/O address past the port space —
/// is an error, never a silent fallback to the legacy block:
/// the spec says the X_ form supersedes, so firmware claiming
/// it invalidly has not described a register we may drive.
fn gas_at(
    bytes: &[u8],
    off: usize,
    table_len: usize,
    block_len: u8,
) -> Result<Option<Gas>, AcpiError> {
    if off + 12 > table_len {
        return Ok(None);
    }
    let raw = &bytes[off..off + 12];
    if raw.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let gas = decode_gas(raw).ok_or(AcpiError::BadLength)?;
    if !gas.is_present() {
        // Non-zero encoding naming address 0 is present-but-bogus,
        // not "absent": falling back to the legacy block would
        // silently drive a register firmware superseded.
        return Err(AcpiError::BadLength);
    }
    // Checked end: an I/O GAS near u64::MAX overflowed the port
    // bound (panic in debug, wrap-accept in release), and a
    // system-memory GAS wrapping the address space is not a
    // register window at all. An access wider than the block
    // would touch adjacent registers.
    let end = gas.address.checked_add(block_len as u64);
    let access_bits = [0u16, 8, 16, 32, 64][gas.access_size as usize];
    if gas.address_space > 1
        || gas.bit_offset != 0
        || gas.bit_width != block_len.saturating_mul(8)
        || access_bits > block_len as u16 * 8
        || end.is_none()
        || (gas.is_system_io() && end.is_some_and(|e| e > 0x1_0000))
    {
        return Err(AcpiError::BadLength);
    }
    Ok(Some(gas))
}

/// A legacy 32-bit I/O-port block as a GAS, when non-zero.
/// Callers validate the port/length pair first.
fn io_block_gas(port: u32, bit_width: u8) -> Option<Gas> {
    if port == 0 {
        return None;
    }
    Some(Gas {
        address_space: 1,
        bit_width,
        bit_offset: 0,
        access_size: 0,
        address: port as u64,
    })
}

/// Parse an FADT ("FACP"). Minimum accepted length is the
/// ACPI 1.0 core (116 bytes, through `flags`); longer tables
/// expose the reset register (116+) and X_ fields (132+) only
/// when the declared length actually covers them. A
/// zero/misaligned resolved DSDT (or misaligned FACS) address
/// is an error: those are pointers the shell would chase. A
/// reset register firmware claims via RESET_REG_SUP but
/// encodes invalidly (zero address, address space no reset can
/// use, or a GAS `decode_gas` rejects) is likewise refused
/// rather than recorded as a register a later rung would
/// write to.
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, AcpiError> {
    let header = parse_sdt(bytes)?;
    if &header.signature != b"FACP" {
        return Err(AcpiError::BadSignature);
    }
    let len = header.length as usize;
    if len < 116 {
        return Err(AcpiError::BadLength);
    }
    // A length cutting through a known field (reset GAS+value,
    // X_ pointers, the eight X_ register GASes, sleep control/
    // status GASes, hypervisor vendor id) is a truncated table,
    // not a table that omits those fields.
    const FIELDS: [(usize, usize); 14] = [
        (116, 129),
        (132, 140),
        (140, 148),
        (148, 160),
        (160, 172),
        (172, 184),
        (184, 196),
        (196, 208),
        (208, 220),
        (220, 232),
        (232, 244),
        (244, 256),
        (256, 268),
        (268, 276),
    ];
    if FIELDS.iter().any(|&(start, end)| start < len && len < end) {
        return Err(AcpiError::BadLength);
    }
    let u32_at = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
    // The 64-bit pointers (ACPI 2.0+, offsets 132/140) win
    // when the table carries them and they are non-zero;
    // firmware that leaves them zero keeps the 32-bit pair.
    let x_dsdt = if len >= 148 { u64_at(140) } else { 0 };
    let dsdt = if x_dsdt != 0 {
        x_dsdt
    } else {
        u32_at(40) as u64
    };
    if dsdt == 0 || dsdt % 4 != 0 {
        return Err(AcpiError::BadLength);
    }
    let x_facs = if len >= 140 { u64_at(132) } else { 0 };
    let firmware_ctrl = if x_facs != 0 {
        x_facs
    } else {
        u32_at(36) as u64
    };
    let facs_addr = if firmware_ctrl == 0 {
        None
    } else if firmware_ctrl % 4 != 0 || firmware_ctrl == dsdt {
        // Misaligned, or aliasing the DSDT: one address cannot
        // be both the firmware control structure and the AML
        // table.
        return Err(AcpiError::BadLength);
    } else {
        Some(firmware_ctrl)
    };
    // Preferred PM profile values past 7 are reserved, as
    // are byte 111 and (when present) bytes 129..132 between
    // the reset value and X_FACS.
    if bytes[44] != 0
        || bytes[45] > 7
        || bytes[111] != 0
        || (len >= 132 && bytes[129..132].iter().any(|&b| b != 0))
    {
        return Err(AcpiError::BadLength);
    }
    let flags = u32_at(112);
    // Flags bits past 21 (LOW_POWER_S0_IDLE) and IAPC bits
    // past 5 are reserved. RTC alarm/century fields are CMOS
    // indices with defined ranges (0 = absent; century must
    // not name an RTC control register 0x0A..=0x0D). The duty
    // throttle field must fit the 16-bit PM1 control register.
    let iapc = u16::from_le_bytes(bytes[109..111].try_into().unwrap());
    if flags >> 22 != 0
        || iapc >> 6 != 0
        || bytes[106] > 31
        || bytes[107] > 12
        || (bytes[108] != 0 && !(0x0E..=0x7F).contains(&bytes[108]))
        || (bytes[105] != 0 && bytes[104] as u16 + bytes[105] as u16 > 16)
    {
        return Err(AcpiError::BadLength);
    }
    // X_ register blocks start at 148, 12 bytes each:
    // PM1a_EVT 148, PM1b_EVT 160, PM1a_CNT 172, PM1b_CNT 184,
    // PM2_CNT 196, PM_TMR 208, GPE0 220, GPE1 232.
    let pm1_event_len = bytes[88];
    let pm1_control_len = bytes[89];
    let pm_timer_len = bytes[91];
    // Legacy register blocks are I/O ports: a present block
    // needs a plausible length and must lie inside the 64K
    // port space, and no two blocks may overlap (driving one
    // would alias the other). PM1 event blocks split into
    // status/enable halves, so their length is even, at
    // least 4; GPE blocks likewise split in halves.
    let legacy_blocks: [(u32, u8); 8] = [
        (u32_at(56), pm1_event_len),
        (u32_at(60), pm1_event_len),
        (u32_at(64), pm1_control_len),
        (u32_at(68), pm1_control_len),
        (u32_at(72), bytes[90]), // PM2_CNT: was unwalked
        (u32_at(76), pm_timer_len),
        (u32_at(80), bytes[92]),
        (u32_at(84), bytes[93]),
    ];
    for (i, &(port, block_len)) in legacy_blocks.iter().enumerate() {
        if port == 0 {
            continue;
        }
        // Upper bounds too: PM1 event/control lengths synthesize
        // a GAS below, and a length past 8 bytes would claim a
        // bit_width > 64 that decode_gas itself rejects.
        let len_ok = match i {
            0 | 1 => (4..=8).contains(&block_len) && block_len % 2 == 0,
            2 | 3 => (2..=8).contains(&block_len),
            4 => (1..=8).contains(&block_len),
            5 => (3..=4).contains(&block_len),
            _ => block_len >= 2 && block_len % 2 == 0,
        };
        if !len_ok || port as u64 + block_len as u64 > 0x1_0000 {
            return Err(AcpiError::BadLength);
        }
        for &(other_port, other_len) in &legacy_blocks[..i] {
            if other_port != 0
                && port < other_port + other_len as u32
                && other_port < port + block_len as u32
            {
                return Err(AcpiError::BadLength);
            }
        }
    }
    if u32_at(48) > 0xFFFF {
        return Err(AcpiError::BadLength); // SMI command is an I/O port
    }
    let reset = if flags & (1 << 10) != 0 && len >= 129 {
        match decode_gas(&bytes[116..128]) {
            Some(gas)
                if gas.is_present()
                    && gas.address_space <= 1
                    && gas.bit_width == 8
                    && gas.bit_offset == 0
                    // Byte register: a wider encoded access would
                    // write adjacent registers on reset.
                    && gas.access_size <= 1
                    && gas.address.checked_add(1).is_some()
                    && (!gas.is_system_io() || gas.address <= 0xFFFF) =>
            {
                Some((gas, bytes[128]))
            }
            _ => return Err(AcpiError::BadLength),
        }
    } else {
        // ACPI 1.0-length table: the reset field does not
        // exist yet, whatever the flag bit says.
        None
    };
    let sci_interrupt = u16::from_le_bytes(bytes[46..48].try_into().unwrap());
    // SCI 0 is the timer IRQ, never the ACPI SCI; SMI
    // enable/disable values must differ when an SMI command
    // port exists to receive them.
    if sci_interrupt == 0
        || (u32_at(48) != 0 && bytes[52] == bytes[53])
        || (u32_at(48) == 0 && (bytes[52] != 0 || bytes[53] != 0))
    {
        return Err(AcpiError::BadLength);
    }
    let smi_command_port = u32_at(48);
    let pm1a_evt = gas_at(bytes, 148, len, pm1_event_len)?
        .or_else(|| io_block_gas(u32_at(56), pm1_event_len.saturating_mul(8)));
    let pm1a_cnt = gas_at(bytes, 172, len, pm1_control_len)?
        .or_else(|| io_block_gas(u32_at(64), pm1_control_len.saturating_mul(8)));
    let pm_tmr = gas_at(bytes, 208, len, pm_timer_len)?
        .or_else(|| io_block_gas(u32_at(76), pm_timer_len.saturating_mul(8)));
    // The remaining X_ register blocks (PM1b_EVT 160,
    // PM1b_CNT 184, PM2_CNT 196, GPE0 220, GPE1 232) and the
    // sleep control/status GASes (244/256) were unwalked: a
    // present-but-bogus encoding was ignored while the table
    // still parsed as describing those registers. Walk them
    // with the same present-but-bogus rule as gas_at. GPE
    // blocks may exceed 8 bytes, so width is only pinned
    // when the declared length fits a GAS bit width.
    let x_block =
        |off: usize, block_len: u8, legacy_port: u32| -> Result<Option<(u8, u64, u8)>, AcpiError> {
            if off + 12 > len || bytes[off..off + 12].iter().all(|&b| b == 0) {
                return Ok((legacy_port != 0).then_some((1, legacy_port as u64, block_len)));
            }
            let raw = &bytes[off..off + 12];
            let address = u64::from_le_bytes(raw[4..12].try_into().unwrap());
            let end = address.checked_add(block_len as u64);
            // Same GAS shape rules gas_at/decode_gas enforce
            // for the PM1a/PM1b/TMR forms: a real bit width
            // (also past 8-byte blocks, where the width is not
            // pinned to the length), an access no wider than
            // the block, and natural alignment for a
            // system-memory access.
            let access_bits = [0u16, 8, 16, 32, 64]
                .get(raw[3] as usize)
                .copied()
                .unwrap_or(u16::MAX);
            if raw[0] > 1
                || raw[1] == 0
                || raw[1] > 64
                || raw[1] % 8 != 0
                || raw[2] != 0
                || raw[3] > 4
                || access_bits > block_len as u16 * 8
                || (raw[0] == 0 && access_bits >= 8 && address % (access_bits / 8) as u64 != 0)
                || address == 0
                || block_len == 0
                || (block_len <= 8 && raw[1] != block_len * 8)
                || end.is_none()
                || (raw[0] == 1 && end.is_some_and(|e| e > 0x1_0000))
            {
                return Err(AcpiError::BadLength);
            }
            Ok(Some((raw[0], address, block_len)))
        };
    let mut resolved: [Option<(u8, u64, u8)>; 8] = [None; 8];
    resolved[0] = pm1a_evt.map(|g| (g.address_space, g.address, pm1_event_len));
    resolved[1] = x_block(160, pm1_event_len, u32_at(60))?;
    resolved[2] = pm1a_cnt.map(|g| (g.address_space, g.address, pm1_control_len));
    resolved[3] = x_block(184, pm1_control_len, u32_at(68))?;
    resolved[4] = x_block(196, bytes[90], u32_at(72))?;
    resolved[5] = pm_tmr.map(|g| (g.address_space, g.address, pm_timer_len));
    resolved[6] = x_block(220, bytes[92], u32_at(80))?;
    resolved[7] = x_block(232, bytes[93], u32_at(84))?;
    // Declared block lengths must satisfy the same per-block
    // shape rules whether the legacy port, the X_ GAS, or
    // both describe the block: the legacy walk above only
    // sees lengths for present legacy ports, so an X_-only
    // block with a 1-byte PM1 event length (no status/enable
    // halves) parsed as a described register.
    let block_lens = [
        pm1_event_len,
        pm1_event_len,
        pm1_control_len,
        pm1_control_len,
        bytes[90],
        pm_timer_len,
        bytes[92],
        bytes[93],
    ];
    for (i, (block, &block_len)) in resolved.iter().zip(&block_lens).enumerate() {
        if block.is_none() {
            continue;
        }
        let len_ok = match i {
            0 | 1 => (4..=8).contains(&block_len) && block_len % 2 == 0,
            2 | 3 => (2..=8).contains(&block_len),
            4 => (1..=8).contains(&block_len),
            5 => (3..=4).contains(&block_len),
            _ => block_len >= 2 && block_len % 2 == 0,
        };
        if !len_ok {
            return Err(AcpiError::BadLength);
        }
    }
    // Sleep control/status registers are byte registers.
    let mut sleep_regs: [Option<(u8, u64, u8)>; 2] = [None; 2];
    for (i, off) in [244usize, 256].into_iter().enumerate() {
        if off + 12 <= len && bytes[off..off + 12].iter().any(|&b| b != 0) {
            let raw = &bytes[off..off + 12];
            let address = u64::from_le_bytes(raw[4..12].try_into().unwrap());
            if raw[0] > 1
                || raw[1] != 8
                || raw[2] != 0
                || raw[3] > 1
                || address == 0
                || address.checked_add(1).is_none()
                || (raw[0] == 1 && address > 0xFFFF)
            {
                return Err(AcpiError::BadLength);
            }
            sleep_regs[i] = Some((raw[0], address, 1));
        }
    }
    // GPE1_BASE is an event number for a present GPE1 block:
    // zero without one, a multiple of 8 with one, and past
    // every GPE0 event (GPE0_LEN/2 status bytes * 8) so the
    // two blocks never claim the same GPE number.
    let gpe1_base = bytes[94];
    if resolved[7].is_none() {
        if gpe1_base != 0 {
            return Err(AcpiError::BadLength);
        }
    } else if gpe1_base % 8 != 0 || (gpe1_base as u16) < bytes[92] as u16 * 4 {
        return Err(AcpiError::BadLength);
    }
    // Reset and sleep registers must not alias a resolved PM
    // block or each other: writing reset/sleep would drive
    // the aliased register instead.
    let extra_regs = [
        reset.map(|(g, _)| (g.address_space, g.address, 1u8)),
        sleep_regs[0],
        sleep_regs[1],
    ];
    for (i, a) in extra_regs.iter().enumerate() {
        for b in resolved.iter().chain(&extra_regs[..i]) {
            if let (Some((a_space, a_addr, a_len)), Some((b_space, b_addr, b_len))) = (a, b) {
                if a_space == b_space
                    && *a_addr < b_addr + *b_len as u64
                    && *b_addr < a_addr + *a_len as u64
                {
                    return Err(AcpiError::BadLength);
                }
            }
        }
    }
    // Resolved blocks in the same address space must not
    // overlap, whichever form (legacy or X_) described them.
    for (i, a) in resolved.iter().enumerate() {
        for b in &resolved[..i] {
            if let (Some((a_space, a_addr, a_len)), Some((b_space, b_addr, b_len))) = (a, b) {
                if a_space == b_space
                    && b_addr
                        .checked_add(*b_len as u64)
                        .is_some_and(|b_end| *a_addr < b_end)
                    && a_addr
                        .checked_add(*a_len as u64)
                        .is_some_and(|a_end| *b_addr < a_end)
                {
                    return Err(AcpiError::BadLength);
                }
            }
        }
    }
    // The SMI command port must not alias a resolved PM
    // block or the reset/sleep registers: writing the
    // ACPI-enable value there would drive that register.
    if smi_command_port != 0 {
        let smi = smi_command_port as u64;
        for reg in resolved.iter().chain(extra_regs.iter()).flatten() {
            if reg.0 == 1 && smi >= reg.1 && smi < reg.1 + reg.2 as u64 {
                return Err(AcpiError::BadLength);
            }
        }
    }
    Ok(Fadt {
        revision: header.revision,
        dsdt,
        dsdt_addr: dsdt,
        firmware_ctrl,
        facs_addr,
        preferred_pm_profile: bytes[45],
        sci_interrupt,
        sci_int: sci_interrupt,
        smi_command_port,
        smi_cmd_port: smi_command_port,
        acpi_enable: bytes[52],
        acpi_disable: bytes[53],
        pm1a_event_block: u32_at(56),
        pm1b_event_block: u32_at(60),
        pm1a_control_block: u32_at(64),
        pm1b_control_block: u32_at(68),
        pm_timer_block: u32_at(76),
        gpe0_block: u32_at(80),
        gpe1_block: u32_at(84),
        pm1_event_len,
        pm1_control_len,
        pm_timer_len,
        pm1a_evt,
        pm1a_cnt,
        pm_tmr,
        pm1_evt_len: pm1_event_len,
        pm1_cnt_len: pm1_control_len,
        pm_tmr_len: pm_timer_len,
        gpe0_blk_len: bytes[92],
        gpe1_blk_len: bytes[93],
        gpe1_base: bytes[94],
        century: bytes[108],
        flags,
        reset_register: reset.map(|(gas, _)| gas),
        reset_value: reset.map_or(0, |(_, value)| value),
        reset,
        iapc_boot_arch: u16::from_le_bytes(bytes[109..111].try_into().unwrap()),
    })
}

/// HPET description table: the timer block's MMIO base and
/// identity. The base GAS must name system memory: HPET
/// registers are MMIO, and a table pointing at I/O space or
/// address 0 is firmware fiction, not a timer. This parses and
/// validates the table only; operating the HPET (and
/// calibrating against it) is a later rung and needs boot
/// evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hpet {
    /// Raw Event Timer Block ID dword, as firmware wrote it.
    pub event_timer_block_id: u32,
    pub hardware_rev_id: u8,
    /// Comparator (timer) count, 3..=32 per the HPET spec.
    pub comparator_count: u8,
    pub counter_size_64: bool,
    pub legacy_replacement: bool,
    pub pci_vendor_id: u16,
    pub base: Gas,
    pub number: u8,
    /// Same HPET number as `number`.
    pub hpet_number: u8,
    pub minimum_tick: u16,
    pub page_protection: u8,
}

pub fn parse_hpet(bytes: &[u8]) -> Result<Hpet, AcpiError> {
    let header = parse_sdt(bytes)?;
    if &header.signature != b"HPET" {
        return Err(AcpiError::BadSignature);
    }
    // The HPET table is exactly 56 bytes; page protection
    // (byte 55) is 0 or 1, other values reserved.
    if header.length as usize != 56 || bytes[55] > 1 {
        return Err(AcpiError::BadLength);
    }
    let block_id = u32::from_le_bytes(bytes[36..40].try_into().unwrap());
    let hardware_rev_id = (block_id & 0xFF) as u8;
    // Bits 12:8 are NUM_TIM_CAP = timers - 1; spec minimum is
    // 3 timers, so a field below 2 is not a real HPET.
    let num_tim_cap = ((block_id >> 8) & 0x1F) as u8;
    if hardware_rev_id == 0
        || num_tim_cap < 2
        || block_id & (1 << 14) != 0
        || matches!(block_id >> 16, 0 | 0xFFFF)
    {
        return Err(AcpiError::BadLength);
    }
    let base = decode_gas(&bytes[40..52]).ok_or(AcpiError::BadLength)?;
    // The HPET register block is memory-mapped by definition;
    // an I/O-space, zero, or misaligned base is not an HPET we
    // can map. Its GAS describes the 64-bit block base at
    // offset 0, and a zero minimum tick describes no timer.
    if !base.is_system_memory()
        || base.address == 0
        || base.address % 8 != 0
        // The register block is at least 1 KiB; a base whose
        // block wraps the address space is not mappable.
        || base.address.checked_add(0x400).is_none()
        || base.bit_width != 64
        || base.bit_offset != 0
        || !matches!(base.access_size, 0 | 4)
        || u16::from_le_bytes(bytes[53..55].try_into().unwrap()) == 0
    {
        return Err(AcpiError::BadLength);
    }
    Ok(Hpet {
        event_timer_block_id: block_id,
        hardware_rev_id,
        comparator_count: num_tim_cap + 1,
        counter_size_64: block_id & (1 << 13) != 0,
        legacy_replacement: block_id & (1 << 15) != 0,
        pci_vendor_id: (block_id >> 16) as u16,
        base,
        number: bytes[52],
        hpet_number: bytes[52],
        minimum_tick: u16::from_le_bytes(bytes[53..55].try_into().unwrap()),
        page_protection: bytes[55],
    })
}

/// HPET General Capabilities and ID register (MMIO offset 0),
/// decoded. Pure bit layout; reading the register is the shell's
/// job and needs a boot to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpetCapabilities {
    pub rev_id: u8,
    pub timer_count: u8,
    pub counter_size_64: bool,
    pub legacy_replacement: bool,
    pub vendor_id: u16,
    /// Main-counter period in femtoseconds (spec: non-zero and
    /// at most 0x05F5_E100 = 100 ns).
    pub period_fs: u32,
}

impl HpetCapabilities {
    /// Counter frequency in Hz (10^15 fs/s / period), floor.
    /// A hand-built zero period yields 0, never a divide panic.
    pub fn frequency_hz(&self) -> u64 {
        if self.period_fs == 0 {
            return 0;
        }
        1_000_000_000_000_000u64 / self.period_fs as u64
    }
    /// Ticks for a duration, checked: `None` on overflow (or a
    /// hand-built zero period) rather than a wrapped
    /// comparator value.
    pub fn ticks_for_ns(&self, ns: u64) -> Option<u64> {
        if self.period_fs == 0 {
            return None;
        }
        // ticks = ns * 1e6 fs/ns / period_fs.
        let ticks = (ns as u128) * 1_000_000u128 / self.period_fs as u128;
        u64::try_from(ticks).ok()
    }
}

pub fn parse_hpet_capabilities(reg: u64) -> Option<HpetCapabilities> {
    let period_fs = (reg >> 32) as u32;
    let rev_id = (reg & 0xFF) as u8;
    // Same inventory rule as the HPET table: at least 3
    // timers (field >= 2), reserved bit 14 clear.
    if rev_id == 0
        || period_fs == 0
        || period_fs > 0x05F5_E100
        || ((reg >> 8) & 0x1F) < 2
        || reg & (1 << 14) != 0
        || matches!((reg >> 16) & 0xFFFF, 0 | 0xFFFF)
    {
        return None;
    }
    Some(HpetCapabilities {
        rev_id,
        timer_count: (((reg >> 8) & 0x1F) as u8) + 1,
        counter_size_64: reg & (1 << 13) != 0,
        legacy_replacement: reg & (1 << 15) != 0,
        vendor_id: (reg >> 16) as u16,
        period_fs,
    })
}

#[cfg(test)]
mod fadt_hpet_boot_tests {
    use super::*;

    fn fix_checksum(b: &mut [u8]) {
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
    }

    fn make_fadt(len: usize) -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0x7FFF_0000u32.to_le_bytes()); // FACS
        b[40..44].copy_from_slice(&0x7FFE_0000u32.to_le_bytes()); // DSDT
        b[45] = 1; // desktop profile
        b[46..48].copy_from_slice(&9u16.to_le_bytes()); // SCI
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes()); // SMI cmd
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x608u32.to_le_bytes());
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[109..111].copy_from_slice(&0x0003u16.to_le_bytes());
        // flags: RESET_REG_SUP
        b[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        if len >= 129 {
            b[116] = 1; // reset reg: system I/O
            b[117] = 8;
            b[119] = 1;
            b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
            b[128] = 0x06;
        }
        if len >= 148 {
            b[132..140].copy_from_slice(&0x1_7FFF_0000u64.to_le_bytes());
            b[140..148].copy_from_slice(&0x1_7FFE_0000u64.to_le_bytes());
        }
        fix_checksum(&mut b[..len]);
        b
    }

    #[test]
    fn parses_fadt_prefers_64bit_pointers() {
        let f = parse_fadt(&make_fadt(276)[..276]).unwrap();
        assert_eq!(f.dsdt, 0x1_7FFE_0000);
        assert_eq!(f.firmware_ctrl, 0x1_7FFF_0000);
        assert_eq!(f.sci_interrupt, 9);
        assert_eq!(f.pm1a_control_block, 0x604);
        assert_eq!(f.pm_timer_block, 0x608);
        assert_eq!(f.iapc_boot_arch, 3);
        assert!(!f.hw_reduced());
        let reset = f.reset_register.unwrap();
        assert_eq!((reset.address_space, reset.address), (1, 0xCF9));
        assert_eq!(f.reset_value, 0x06);
        // ACPI 1.0-length table: 32-bit pointers, no reset reg.
        let f = parse_fadt(&make_fadt(116)[..116]).unwrap();
        assert_eq!(f.dsdt, 0x7FFE_0000);
        assert_eq!(f.reset_register, None);
    }

    #[test]
    fn fadt_refuses_zero_dsdt_short_and_bogus_reset() {
        let mut b = make_fadt(276);
        b[40..44].copy_from_slice(&0u32.to_le_bytes());
        b[140..148].copy_from_slice(&0u64.to_le_bytes());
        fix_checksum(&mut b);
        assert_eq!(parse_fadt(&b[..276]), Err(AcpiError::BadLength));
        assert_eq!(
            parse_fadt(&make_fadt(100)[..100]),
            Err(AcpiError::BadLength)
        );
        let mut b = make_fadt(276);
        b[120..128].copy_from_slice(&0u64.to_le_bytes());
        fix_checksum(&mut b);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength));
        let mut b = make_fadt(276);
        b[0] = b'X';
        fix_checksum(&mut b);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadSignature));
        // Corrupt checksum refuses even with good fields.
        let mut b = make_fadt(276);
        b[45] ^= 1;
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadChecksum));
    }

    #[test]
    fn parses_hpet_and_refuses_non_mmio_base() {
        let mut b = [0u8; 56];
        b[0..4].copy_from_slice(b"HPET");
        b[4..8].copy_from_slice(&56u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0x8086_A201u32.to_le_bytes());
        b[40] = 0; // system memory
        b[41] = 64;
        b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        b[52] = 0;
        b[53..55].copy_from_slice(&0x0080u16.to_le_bytes());
        fix_checksum(&mut b);
        let h = parse_hpet(&b).unwrap();
        assert_eq!(h.base.address, 0xFED0_0000);
        assert_eq!(h.minimum_tick, 0x80);
        let mut bad = b.clone();
        bad[40] = 1; // I/O space is not an HPET base
        fix_checksum(&mut bad);
        assert_eq!(parse_hpet(&bad), Err(AcpiError::BadLength));
        let mut bad = b;
        bad[44..52].copy_from_slice(&0u64.to_le_bytes());
        fix_checksum(&mut bad);
        assert_eq!(parse_hpet(&bad), Err(AcpiError::BadLength));
    }
}

#[cfg(test)]
mod mcfg_tests {
    use super::*;

    fn make_mcfg() -> [u8; 44 + 32] {
        let mut b = [0u8; 44 + 32];
        b[0..4].copy_from_slice(b"MCFG");
        b[4..8].copy_from_slice(&((44 + 32) as u32).to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        // Entry 0: segment 0, buses 0..=255 at 0xB000_0000 (q35-like).
        b[44..52].copy_from_slice(&0xB000_0000u64.to_le_bytes());
        b[52..54].copy_from_slice(&0u16.to_le_bytes());
        b[54] = 0;
        b[55] = 255;
        // Entry 1: bogus (end < start), must be skipped.
        b[60..68].copy_from_slice(&0xC000_0000u64.to_le_bytes());
        b[70] = 10;
        b[71] = 5;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        b
    }

    #[test]
    fn parses_mcfg_and_skips_bogus() {
        let b = make_mcfg();
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 4];
        let (n, truncated) = parse_mcfg(&b, &mut out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(truncated, 0); // bogus entry skipped, not truncation
        assert_eq!(out[0].base, 0xB000_0000);
        assert!(out[0].contains(0, 200));
        assert!(!out[0].contains(1, 0));
        assert_eq!(out[0].window_bytes(), 256 << 20);
    }

    #[test]
    fn rejects_wrong_signature() {
        let mut b = make_mcfg();
        b[0] = b'X';
        // Fix checksum so signature is the failing check.
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 1];
        assert_eq!(parse_mcfg(&b, &mut out), Err(AcpiError::BadSignature));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rsdp_v2() -> [u8; 36] {
        let mut b = [0u8; 36];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[9..15].copy_from_slice(b"CRABBY");
        b[15] = 2;
        b[16..20].copy_from_slice(&0x000F_0000u32.to_le_bytes());
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&0x0000_0001_0000_0000u64.to_le_bytes());
        // Fix v1 checksum (byte 8) over first 20 bytes.
        let sum: u8 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[8] = 0u8.wrapping_sub(sum);
        // Fix extended checksum (byte 32) over all 36.
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[32] = 0u8.wrapping_sub(sum);
        b
    }

    #[test]
    fn parses_rsdp_v2() {
        let b = make_rsdp_v2();
        let r = parse_rsdp(&b).unwrap();
        assert_eq!(r.revision, 2);
        assert_eq!(r.xsdt_addr, Some(0x1_0000_0000));
        assert_eq!(&r.oem_id, b"CRABBY");
    }

    #[test]
    fn rejects_corrupt_rsdp() {
        let mut b = make_rsdp_v2();
        b[16] ^= 0xFF;
        assert_eq!(parse_rsdp(&b), Err(AcpiError::BadChecksum));
        let mut b = make_rsdp_v2();
        b[0] = b'X';
        assert_eq!(parse_rsdp(&b), Err(AcpiError::BadSignature));
        assert_eq!(parse_rsdp(&b[..10]), Err(AcpiError::TooShort));
    }

    #[test]
    fn parses_xsdt_entries() {
        // XSDT with 2 entries: 36 + 16 = 52 bytes.
        let mut b = [0u8; 52];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&52u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..44].copy_from_slice(&0x1111_0000u64.to_le_bytes());
        b[44..52].copy_from_slice(&0x2222_0000u64.to_le_bytes());
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        let h = parse_sdt(&b).unwrap();
        assert_eq!(&h.signature, b"XSDT");
        assert_eq!(xsdt_entry_count(&h), 2);
        assert_eq!(xsdt_entry(&b, 1), Some(0x2222_0000));
        assert_eq!(xsdt_entry(&b, 2), None);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn xsdt_entry_huge_index_does_not_overflow() {
        assert_eq!(xsdt_entry(&[0u8; 64], usize::MAX), None);
        assert_eq!(xsdt_entry(&[0u8; 64], usize::MAX / 8), None);
    }
    #[test]
    fn xsdt_entry_beyond_declared_length_is_none() {
        // Slice is longer than the table: entry 1 lives in the
        // next table's bytes and must not be returned.
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&44u32.to_le_bytes());
        b[36..44].copy_from_slice(&0x1111_0000u64.to_le_bytes());
        b[44..52].copy_from_slice(&0x2222_0000u64.to_le_bytes());
        let sum: u8 = b[..44].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
        assert_eq!(xsdt_entry(&b, 0), Some(0x1111_0000));
        assert_eq!(xsdt_entry(&b, 1), None);
        b[0] = b'F'; // not an XSDT at all
        assert_eq!(xsdt_entry(&b, 0), None);
    }
    #[test]
    fn mcfg_window_bytes_inverted_range_is_zero() {
        let e = McfgEntry {
            base: 0x1000_0000,
            segment: 0,
            start_bus: 10,
            end_bus: 5,
        };
        assert_eq!(e.window_bytes(), 0);
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    fn fix_rsdp(b: &mut [u8; 36]) {
        b[8] = 0;
        b[32] = 0;
        let s: u8 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[8] = 0u8.wrapping_sub(s);
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[32] = 0u8.wrapping_sub(s);
    }
    fn rsdp() -> [u8; 36] {
        let mut b = [0u8; 36];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[9..15].copy_from_slice(b"CRABBY");
        b[15] = 2;
        b[16..20].copy_from_slice(&0xF_0000u32.to_le_bytes());
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        fix_rsdp(&mut b);
        b
    }
    #[test]
    fn rsdp_zero_table_addresses_rejected() {
        // find_table dereferences xsdt_addr/rsdt_addr: a checksummed
        // RSDP naming address 0 must not become a null dereference.
        let mut b = rsdp();
        b[24..32].copy_from_slice(&0u64.to_le_bytes());
        fix_rsdp(&mut b);
        assert!(parse_rsdp(&b).is_err());
        let mut b = rsdp();
        b[15] = 0;
        b[16..20].copy_from_slice(&0u32.to_le_bytes());
        fix_rsdp(&mut b);
        assert!(parse_rsdp(&b).is_err());
    }
    #[test]
    fn mcfg_physically_overlapping_windows_skipped() {
        // Two windows, different segments, same ECAM base: segment 1
        // would alias segment 0 config space. Second must be skipped.
        let mut b = [0u8; 44 + 32];
        b[0..4].copy_from_slice(b"MCFG");
        b[4..8].copy_from_slice(&76u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        for (i, seg) in [0u16, 1].iter().enumerate() {
            let off = 44 + i * 16;
            b[off..off + 8].copy_from_slice(&0xB000_0000u64.to_le_bytes());
            b[off + 8..off + 10].copy_from_slice(&seg.to_le_bytes());
            b[off + 10] = 0;
            b[off + 11] = 15;
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 4];
        let (n, truncated) = parse_mcfg(&b, &mut out).unwrap();
        assert_eq!((n, truncated), (1, 0));
    }
}

#[cfg(test)]
mod fadt_hpet_tests {
    use super::*;

    fn fix_checksum(b: &mut [u8]) {
        b[9] = 0;
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
    }

    fn make_fadt(len: usize) -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xF_1000u32.to_le_bytes()); // FACS
        b[40..44].copy_from_slice(&0xF_2000u32.to_le_bytes()); // DSDT
        b[45] = 1; // desktop profile
        b[46..48].copy_from_slice(&9u16.to_le_bytes()); // SCI_INT
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes()); // SMI_CMD
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x400u32.to_le_bytes()); // PM1a_EVT
        b[64..68].copy_from_slice(&0x404u32.to_le_bytes()); // PM1a_CNT
        b[76..80].copy_from_slice(&0x408u32.to_le_bytes()); // PM_TMR
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[109..111].copy_from_slice(&0b11u16.to_le_bytes()); // legacy + 8042
        b[112..116].copy_from_slice(&((1u32 << 10) | (1 << 20)).to_le_bytes());
        // Reset GAS at 116: system I/O port 0xCF9, byte access.
        b[116] = 1;
        b[117] = 8;
        b[119] = 1;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[128] = 0x0E;
        // X_DSDT at 140 supersedes the 32-bit DSDT.
        b[140..148].copy_from_slice(&0x1_0000_2000u64.to_le_bytes());
        fix_checksum(&mut b[..len]);
        b
    }

    #[test]
    fn parses_fadt_full_and_short() {
        let b = make_fadt(276);
        let f = parse_fadt(&b[..276]).unwrap();
        assert_eq!(f.dsdt_addr, 0x1_0000_2000);
        assert_eq!(f.facs_addr, Some(0xF_1000));
        assert_eq!(f.sci_int, 9);
        assert!(f.hw_reduced() && f.reset_supported() && f.has_8042());
        let (gas, value) = f.reset.unwrap();
        assert!(gas.is_system_io() && gas.address == 0xCF9 && value == 0x0E);
        assert_eq!(f.pm_tmr.unwrap().address, 0x408);
        // ACPI 1.0-length table: no reset/X_ fields are invented.
        let b = make_fadt(116);
        let f = parse_fadt(&b[..116]).unwrap();
        assert_eq!(f.dsdt_addr, 0xF_2000);
        assert_eq!(f.reset, None);
    }

    #[test]
    fn fadt_hostile_tables_rejected() {
        let mut b = make_fadt(276);
        b[40..44].copy_from_slice(&0u32.to_le_bytes());
        b[140..148].copy_from_slice(&0u64.to_le_bytes());
        fix_checksum(&mut b);
        assert!(parse_fadt(&b).is_err()); // no DSDT anywhere
        let b = make_fadt(100);
        assert_eq!(parse_fadt(&b[..100]), Err(AcpiError::BadLength));
        // Reset flag clear: reset fields present but not valid.
        let mut b = make_fadt(276);
        b[112..116].copy_from_slice(&0u32.to_le_bytes());
        fix_checksum(&mut b);
        assert_eq!(parse_fadt(&b).unwrap().reset, None);
    }

    fn make_hpet() -> [u8; 56] {
        let mut b = [0u8; 56];
        b[0..4].copy_from_slice(b"HPET");
        b[4..8].copy_from_slice(&56u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        // rev 1, 3 timers (field 2), 64-bit counter, legacy repl.,
        // vendor 0x8086.
        let block_id: u32 = 1 | (2 << 8) | (1 << 13) | (1 << 15) | (0x8086 << 16);
        b[36..40].copy_from_slice(&block_id.to_le_bytes());
        b[40] = 0; // system memory
        b[41] = 64; // GAS bit width
        b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        b[53..55].copy_from_slice(&0x80u16.to_le_bytes());
        fix_checksum(&mut b);
        b
    }

    #[test]
    fn parses_hpet_and_capabilities() {
        let h = parse_hpet(&make_hpet()).unwrap();
        assert_eq!(h.comparator_count, 3);
        assert!(h.counter_size_64 && h.legacy_replacement);
        assert_eq!(h.base.address, 0xFED0_0000);
        // ~14.318 MHz HPET: period 69,841,279 fs = 69.84 ns,
        // under the 100 ns spec cap.
        let reg: u64 = 1 | (2 << 8) | (1 << 13) | (0x8086u64 << 16) | (69_841_279u64 << 32);
        let cap = parse_hpet_capabilities(reg).unwrap();
        assert_eq!(cap.timer_count, 3);
        assert_eq!(cap.frequency_hz(), 14_318_179); // floor
        assert_eq!(cap.ticks_for_ns(1_000_000), Some(14_318));
        let fast = HpetCapabilities {
            period_fs: 1,
            ..cap
        };
        assert_eq!(fast.ticks_for_ns(u64::MAX), None);
        assert_eq!(parse_hpet_capabilities(0), None);
        assert_eq!(parse_hpet_capabilities(1 | (0x05F5_E101u64 << 32)), None);
    }

    #[test]
    fn hpet_hostile_tables_rejected() {
        let mut b = make_hpet();
        b[40] = 1; // I/O space base: not MMIO
        fix_checksum(&mut b);
        assert!(parse_hpet(&b).is_err());
        let mut b = make_hpet();
        b[44..52].copy_from_slice(&0u64.to_le_bytes());
        fix_checksum(&mut b);
        assert!(parse_hpet(&b).is_err());
        let mut b = make_hpet();
        b[36] = 0; // rev 0
        fix_checksum(&mut b);
        assert!(parse_hpet(&b).is_err());
    }

    #[test]
    fn gas_decode_bounds() {
        assert!(decode_gas(&[0, 64, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0]).is_some());
        assert!(decode_gas(&[0, 8, 60, 1, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_gas(&[0, 8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_gas(&[0u8; 11]).is_none());
    }

    #[test]
    fn xsdt_entry_verifies_checksum_and_filters_zero() {
        let mut b = [0u8; 52];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&52u32.to_le_bytes());
        b[10..16].copy_from_slice(b"CRABBY");
        // Entry 0 zero, entry 1 misaligned: both filtered.
        b[44..52].copy_from_slice(&0x1111_0001u64.to_le_bytes());
        fix_checksum(&mut b);
        assert_eq!(xsdt_entry(&b, 0), None);
        assert_eq!(xsdt_entry(&b, 1), None);
        b[44] ^= 0xFF; // break checksum
        assert_eq!(xsdt_entry(&b, 1), None);
        // Partial trailing entry: malformed, count 0.
        let mut b = [0u8; 47];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&47u32.to_le_bytes());
        fix_checksum(&mut b);
        let h = parse_sdt(&b).unwrap();
        assert_eq!(xsdt_entry_count(&h), 0);
        assert_eq!(xsdt_entry(&b, 0), None);
    }

    #[test]
    fn rsdt_entries_parse() {
        let mut b = [0u8; 44];
        b[0..4].copy_from_slice(b"RSDT");
        b[4..8].copy_from_slice(&44u32.to_le_bytes());
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xF_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0xF_1000u32.to_le_bytes());
        fix_checksum(&mut b);
        let h = parse_sdt(&b).unwrap();
        assert_eq!(rsdt_entry_count(&h), 2);
        assert_eq!(rsdt_entry(&b, 1), Some(0xF_1000));
        assert_eq!(rsdt_entry(&b, 2), None);
    }

    #[test]
    fn mcfg_partial_tail_and_truncated_overlap() {
        // Length with a partial third entry: malformed.
        let mut b = [0u8; 44 + 16 + 8];
        b[0..4].copy_from_slice(b"MCFG");
        b[4..8].copy_from_slice(&((44 + 16 + 8) as u32).to_le_bytes());
        b[10..16].copy_from_slice(b"CRABBY");
        fix_checksum(&mut b);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 4];
        assert_eq!(parse_mcfg(&b, &mut out), Err(AcpiError::BadLength));
        // Capacity 1: entry 2 overlaps truncated entry 1, so it
        // is bogus, not "valid but truncated".
        let mut b = [0u8; 44 + 48];
        b[0..4].copy_from_slice(b"MCFG");
        b[4..8].copy_from_slice(&92u32.to_le_bytes());
        b[10..16].copy_from_slice(b"CRABBY");
        for (i, base) in [0xA000_0000u64, 0xB000_0000, 0xB000_0000]
            .iter()
            .enumerate()
        {
            let off = 44 + i * 16;
            b[off..off + 8].copy_from_slice(&base.to_le_bytes());
            b[off + 8..off + 10].copy_from_slice(&(i as u16).to_le_bytes());
            b[off + 11] = 15;
        }
        fix_checksum(&mut b);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 1];
        assert_eq!(parse_mcfg(&b, &mut out), Ok((1, 1)));
    }

    #[test]
    fn rsdp_revision_one_rejected() {
        let mut b = [0u8; 36];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[9..15].copy_from_slice(b"CRABBY");
        b[15] = 1;
        b[16..20].copy_from_slice(&0xF_0000u32.to_le_bytes());
        let s: u8 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[8] = 0u8.wrapping_sub(s);
        assert!(parse_rsdp(&b).is_err());
    }
}

#[cfg(test)]
mod proof_kc_tests {
    use super::*;

    fn fix(b: &mut [u8]) {
        b[9] = 0;
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
    }

    fn fadt(len: usize) -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0xF_1000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0xF_2000u32.to_le_bytes());
        b[45] = 1;
        b[46..48].copy_from_slice(&9u16.to_le_bytes());
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x400u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x404u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x408u32.to_le_bytes());
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        b[116] = 1;
        b[117] = 8;
        b[119] = 1;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[128] = 0x06;
        fix(&mut b[..len]);
        b
    }

    fn hpet() -> [u8; 56] {
        let mut b = [0u8; 56];
        b[0..4].copy_from_slice(b"HPET");
        b[4..8].copy_from_slice(&56u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        let id: u32 = 1 | (2 << 8) | (1 << 13) | (1 << 15) | (0x8086 << 16);
        b[36..40].copy_from_slice(&id.to_le_bytes());
        b[41] = 64;
        b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        b[53..55].copy_from_slice(&0x80u16.to_le_bytes());
        fix(&mut b);
        b
    }

    #[test]
    fn gas_zero_width_and_access_mismatch_refused() {
        // Width 0 names no register; a field starting past the
        // encoded access size is unreachable by that access.
        // (Access size may be smaller than the register width:
        // PM1 blocks are 32-bit registers accessed as words.)
        assert!(decode_gas(&[0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_gas(&[0, 8, 8, 1, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_gas(&[0, 32, 0, 2, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_some());
        assert!(decode_gas(&[0, 32, 0, 3, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_some());
        assert!(decode_gas(&[0, 64, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]).is_some());
    }

    #[test]
    fn fadt_partial_field_lengths_refused() {
        // Lengths cutting through reset GAS/value, X_FACS,
        // X_DSDT, or an X_ register GAS are truncated tables,
        // not tables that merely omit those fields.
        for len in [120usize, 128, 136, 144, 154, 166, 214] {
            let b = fadt(len);
            assert!(parse_fadt(&b[..len]).is_err(), "len {len}");
        }
        assert!(parse_fadt(&fadt(116)[..116]).is_ok());
        assert!(parse_fadt(&fadt(276)[..276]).is_ok());
    }

    #[test]
    fn fadt_bogus_x_gas_and_legacy_blocks_refused() {
        // X_PM1a_EVT in EC space / zero width / I/O past 64K:
        // firmware claims the X form, so no silent legacy
        // fallback to a different register.
        for (space, width, addr) in [(3u8, 32u8, 0x400u64), (1, 0, 0x400), (1, 32, 0x1_0000)] {
            let mut b = fadt(276);
            b[148] = space;
            b[149] = width;
            b[152..160].copy_from_slice(&addr.to_le_bytes());
            fix(&mut b);
            assert!(
                parse_fadt(&b).is_err(),
                "space {space} width {width} addr {addr:#x}"
            );
        }
        // Legacy port past the I/O space, zero-length block,
        // and evt/cnt overlap.
        let mut b = fadt(276);
        b[56..60].copy_from_slice(&0x1_0000u32.to_le_bytes());
        fix(&mut b);
        assert!(parse_fadt(&b).is_err(), "legacy port past 64K");
        let mut b = fadt(276);
        b[88] = 0;
        fix(&mut b);
        assert!(parse_fadt(&b).is_err(), "zero PM1_EVT_LEN with a block");
        let mut b = fadt(276);
        b[64..68].copy_from_slice(&0x402u32.to_le_bytes()); // inside evt 0x400..0x404
        fix(&mut b);
        assert!(parse_fadt(&b).is_err(), "PM blocks overlap");
        // DSDT aliasing FACS.
        let mut b = fadt(276);
        b[40..44].copy_from_slice(&0xF_1000u32.to_le_bytes());
        fix(&mut b);
        assert!(parse_fadt(&b).is_err(), "DSDT == FACS");
    }

    #[test]
    fn hpet_strictness_and_capabilities() {
        assert!(parse_hpet(&hpet()).is_ok());
        let mut b = hpet();
        b[41] = 8; // base GAS must describe the 64-bit block base
        fix(&mut b);
        assert!(parse_hpet(&b).is_err(), "HPET GAS width");
        let mut b = hpet();
        b[42] = 8; // bit offset
        fix(&mut b);
        assert!(parse_hpet(&b).is_err(), "HPET GAS offset");
        let mut b = hpet();
        b[53..55].copy_from_slice(&0u16.to_le_bytes());
        fix(&mut b);
        assert!(parse_hpet(&b).is_err(), "minimum_tick 0");
        let mut b = hpet();
        b[36..40].copy_from_slice(&(1u32 | (2 << 8) | (1 << 14) | (0x8086 << 16)).to_le_bytes());
        fix(&mut b);
        assert!(parse_hpet(&b).is_err(), "reserved block-id bit 14");
        // Capabilities: fewer than 3 timers is not an HPET,
        // matching parse_hpet; reserved bit 14 likewise.
        let period = 69_841_279u64 << 32;
        assert!(parse_hpet_capabilities(1 | period).is_none(), "1 timer");
        assert!(
            parse_hpet_capabilities(1 | (1 << 8) | period).is_none(),
            "2 timers"
        );
        assert!(parse_hpet_capabilities(1 | (2 << 8) | (1 << 14) | period).is_none());
        // Hand-built zero period must not divide by zero.
        let cap = HpetCapabilities {
            rev_id: 1,
            timer_count: 3,
            counter_size_64: true,
            legacy_replacement: false,
            vendor_id: 0x8086,
            period_fs: 0,
        };
        assert_eq!(cap.frequency_hz(), 0);
        assert_eq!(cap.ticks_for_ns(1_000), None);
    }

    #[test]
    fn seeded_mutation_corpus_never_panics() {
        // Deterministic LCG mutations of valid FADT/HPET/GAS
        // inputs, checksums repaired half the time so semantic
        // checks (not just the checksum) see the mutations.
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for round in 0..4000 {
            let mut b = fadt(276);
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % 276;
                b[at] ^= (next() % 255 + 1) as u8;
            }
            if round % 2 == 0 {
                fix(&mut b);
            }
            let _ = parse_fadt(&b);
            let mut h = hpet();
            for _ in 0..1 + next() % 3 {
                let at = (next() as usize) % 56;
                h[at] ^= (next() % 255 + 1) as u8;
            }
            if round % 2 == 0 {
                fix(&mut h);
            }
            let _ = parse_hpet(&h);
            let mut g = [0u8; 12];
            for byte in &mut g {
                *byte = next() as u8;
            }
            if let Some(gas) = decode_gas(&g) {
                assert!(gas.bit_width >= 1 && gas.bit_width <= 64);
                assert!(gas.bit_offset as u16 + gas.bit_width as u16 <= 64);
            }
            let _ = parse_hpet_capabilities((next() as u64) << 32 | next() as u64);
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    fn fix(b: &mut [u8]) {
        b[9] = 0;
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
    }
    fn fadt(len: usize) -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 6;
        b[36..40].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0x7FFE_0000u32.to_le_bytes());
        b[46..48].copy_from_slice(&9u16.to_le_bytes());
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x608u32.to_le_bytes());
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        fix(&mut b[..len]);
        b
    }
    fn set_gas(b: &mut [u8; 276], off: usize, space: u8, width: u8, addr: u64) {
        b[off] = space;
        b[off + 1] = width;
        b[off + 2] = 0;
        b[off + 3] = 0;
        b[off + 4..off + 12].copy_from_slice(&addr.to_le_bytes());
    }

    #[test]
    fn fadt_io_gas_near_u64_max_rejected_without_overflow() {
        let mut b = fadt(276);
        set_gas(&mut b, 148, 1, 32, u64::MAX); // X_PM1a_EVT, I/O space
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_err());
    }

    #[test]
    fn fadt_wrapping_system_memory_gas_rejected() {
        let mut b = fadt(276);
        set_gas(&mut b, 148, 0, 32, u64::MAX - 1); // wraps with len 4
        set_gas(&mut b, 172, 0, 16, 0x1000);
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_err());
        // Alone (no overlap partner) it is still a wrapping window.
        let mut b = fadt(276);
        set_gas(&mut b, 148, 0, 32, u64::MAX - 1);
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_err());
    }

    #[test]
    fn fadt_legacy_block_len_cannot_exceed_gas_width() {
        // pm1_event_len 16 would synthesize a GAS with bit_width
        // 128, which decode_gas itself rejects.
        let mut b = fadt(116);
        b[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x1100u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x1200u32.to_le_bytes());
        b[88] = 16;
        fix(&mut b[..116]);
        assert!(parse_fadt(&b[..116]).is_err());
        let mut b = fadt(116);
        b[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x1100u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x1200u32.to_le_bytes());
        b[89] = 16; // pm1_control_len
        fix(&mut b[..116]);
        assert!(parse_fadt(&b[..116]).is_err());
    }

    #[test]
    fn fadt_nonzero_x_gas_with_zero_address_is_not_silent_fallback() {
        let mut b = fadt(276);
        set_gas(&mut b, 148, 1, 32, 0); // present-but-bogus X_ form
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_err());
    }

    #[test]
    fn hpet_wrapping_base_rejected() {
        let mut b = [0u8; 56];
        b[0..4].copy_from_slice(b"HPET");
        b[4..8].copy_from_slice(&56u32.to_le_bytes());
        b[8] = 1;
        // block id: rev 1, num_tim_cap 2, vendor 0x8086
        b[36..40].copy_from_slice(&0x8086_0201u32.to_le_bytes());
        b[40] = 0; // system memory
        b[41] = 64;
        b[44..52].copy_from_slice(&(u64::MAX - 7).to_le_bytes());
        b[53..55].copy_from_slice(&1u16.to_le_bytes());
        fix(&mut b);
        assert!(parse_hpet(&b).is_err());
    }

    #[test]
    fn fadt_access_wider_than_block_rejected() {
        // X_PM1a_CNT is a 16-bit block; a qword access size would
        // touch adjacent registers.
        let mut b = fadt(276);
        set_gas(&mut b, 172, 1, 16, 0x1000);
        b[172 + 3] = 4; // access_size qword
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_err());
        // Access narrower than the block stays valid (PM1 words).
        let mut b = fadt(276);
        set_gas(&mut b, 148, 1, 32, 0x1000);
        b[148 + 3] = 2;
        fix(&mut b[..276]);
        assert!(parse_fadt(&b[..276]).is_ok());
    }
}

#[cfg(test)]
mod proof3_xsdt_tests {
    extern crate std;
    use super::*;

    #[test]
    fn implausibly_large_xsdt_is_malformed_not_quadratic() {
        // 2000-entry XSDT with a valid checksum: entry access and
        // count both refuse it instead of re-checksumming ~16 KiB
        // per entry during enumeration.
        let entries = 2000usize;
        let len = 36 + entries * 8;
        let mut b = std::vec![0u8; len];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 1;
        for i in 0..entries {
            b[36 + i * 8..36 + i * 8 + 8].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
        assert_eq!(xsdt_entry(&b, 0), None);
        let header = parse_sdt(&b).unwrap();
        assert_eq!(xsdt_entry_count(&header), 0);
    }
}

#[cfg(test)]
mod proof6_unwalked_fields_tests {
    use super::*;

    fn fix(b: &mut [u8]) {
        b[9] = 0;
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
    }
    fn sdt(sig: &[u8; 4], len: usize) -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(sig);
        b[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b
    }
    fn fadt() -> [u8; 276] {
        let mut b = sdt(b"FACP", 276);
        b[36..40].copy_from_slice(&0xF_1000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0xF_2000u32.to_le_bytes());
        b[45] = 1;
        b[46..48].copy_from_slice(&9u16.to_le_bytes());
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x400u32.to_le_bytes()); // PM1a_EVT
        b[64..68].copy_from_slice(&0x404u32.to_le_bytes()); // PM1a_CNT
        b[76..80].copy_from_slice(&0x408u32.to_le_bytes()); // PM_TMR
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[92] = 4; // GPE0_LEN
        fix(&mut b);
        b
    }
    fn gas(b: &mut [u8], off: usize, space: u8, width: u8, addr: u64) {
        b[off] = space;
        b[off + 1] = width;
        b[off + 3] = 1;
        b[off + 4..off + 12].copy_from_slice(&addr.to_le_bytes());
    }

    #[test]
    fn rsdp_reserved_revision_and_length_walked() {
        let mut b = [0u8; 40];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[9..15].copy_from_slice(b"CRABBY");
        b[15] = 2;
        b[16..20].copy_from_slice(&0xF_0000u32.to_le_bytes());
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        let fix_rsdp = |b: &mut [u8; 40], len: usize| {
            b[8] = 0;
            b[32] = 0;
            let s: u8 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
            b[8] = 0u8.wrapping_sub(s);
            let s: u8 = b[..len].iter().fold(0u8, |a, &x| a.wrapping_add(x));
            b[32] = 0u8.wrapping_sub(s);
        };
        fix_rsdp(&mut b, 36);
        assert!(parse_rsdp(&b[..36]).is_ok());
        // Reserved bytes 33..36 must be zero.
        let mut bad = b;
        bad[34] = 1;
        fix_rsdp(&mut bad, 36);
        assert!(parse_rsdp(&bad[..36]).is_err(), "reserved nonzero");
        // Revision past the defined 2 is an unknown layout.
        let mut bad = b;
        bad[15] = 3;
        fix_rsdp(&mut bad, 36);
        assert!(parse_rsdp(&bad[..36]).is_err(), "revision 3");
        // Length is exactly 36 for revision 2.
        let mut bad = b;
        bad[20..24].copy_from_slice(&40u32.to_le_bytes());
        fix_rsdp(&mut bad, 40);
        assert!(parse_rsdp(&bad[..40]).is_err(), "length 40");
    }

    #[test]
    fn mcfg_reserved_fields_walked() {
        let mut b = sdt(b"MCFG", 60);
        b[44..52].copy_from_slice(&0xB000_0000u64.to_le_bytes());
        b[55] = 15;
        fix(&mut b[..60]);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 2];
        assert_eq!(parse_mcfg(&b, &mut out).unwrap().0, 1);
        // Reserved bytes after the SDT header.
        let mut bad = b.clone();
        bad[40] = 1;
        fix(&mut bad[..60]);
        assert!(parse_mcfg(&bad, &mut out).is_err(), "header reserved");
        // Per-entry reserved dword: entry is bogus, skipped.
        let mut bad = b;
        bad[56] = 1;
        fix(&mut bad[..60]);
        assert_eq!(parse_mcfg(&bad, &mut out).unwrap().0, 0, "entry reserved");
    }

    #[test]
    fn fadt_unwalked_blocks_walked() {
        assert!(parse_fadt(&fadt()).is_ok());
        // Preferred PM profile past the defined values.
        let mut bad = fadt();
        bad[45] = 8;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "pm profile 8");
        // Reserved bytes: 111, and 129..132 after reset value.
        for off in [111usize, 130] {
            let mut bad = fadt();
            bad[off] = 1;
            fix(&mut bad);
            assert!(parse_fadt(&bad).is_err(), "reserved at {off}");
        }
        // PM2_CNT legacy block overlapping PM1a_EVT, and past
        // the I/O port space.
        let mut bad = fadt();
        bad[72..76].copy_from_slice(&0x400u32.to_le_bytes());
        bad[90] = 1;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "PM2 overlaps PM1a");
        let mut bad = fadt();
        bad[72..76].copy_from_slice(&0x1_0000u32.to_le_bytes());
        bad[90] = 1;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "PM2 past port space");
        // A sane PM2 block verifies.
        let mut ok = fadt();
        ok[72..76].copy_from_slice(&0x410u32.to_le_bytes());
        ok[90] = 1;
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "sane PM2");
        // Present-but-bogus X_ blocks beyond the three resolved
        // ones: X_PM1b_EVT (160), X_PM2_CNT (196), X_GPE0 (220),
        // X_GPE1 (232). Wrong address space must not be ignored.
        for off in [160usize, 196, 220, 232] {
            let mut bad = fadt();
            gas(&mut bad, off, 2, 32, 0x420);
            fix(&mut bad);
            assert!(parse_fadt(&bad).is_err(), "bogus X_ GAS at {off}");
        }
        // Sane X_GPE0 in I/O space verifies; the same block
        // aliasing PM1a_EVT does not.
        let mut ok = fadt();
        gas(&mut ok, 220, 1, 32, 0x420);
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "sane X_GPE0");
        let mut bad = fadt();
        gas(&mut bad, 220, 1, 32, 0x400);
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "X_GPE0 aliases PM1a_EVT");
        // Sleep control/status GASes (244/256) present-but-bogus.
        for off in [244usize, 256] {
            let mut bad = fadt();
            gas(&mut bad, off, 2, 8, 0x430);
            fix(&mut bad);
            assert!(parse_fadt(&bad).is_err(), "bogus sleep GAS at {off}");
        }
        let mut ok = fadt();
        gas(&mut ok, 244, 1, 8, 0x430);
        gas(&mut ok, 256, 1, 8, 0x431);
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "sane sleep GASes");
    }

    #[test]
    fn hpet_reserved_fields_walked() {
        let mut b = sdt(b"HPET", 56);
        let block_id: u32 = 1 | (2 << 8) | (1 << 13) | (0x8086 << 16);
        b[36..40].copy_from_slice(&block_id.to_le_bytes());
        b[41] = 64;
        b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        b[53..55].copy_from_slice(&0x80u16.to_le_bytes());
        fix(&mut b[..56]);
        assert!(parse_hpet(&b[..56]).is_ok());
        // Page protection is 0 or 1; other values are reserved.
        let mut bad = b.clone();
        bad[55] = 2;
        fix(&mut bad[..56]);
        assert!(parse_hpet(&bad[..56]).is_err(), "page_protection 2");
        // The HPET table is exactly 56 bytes.
        let mut bad = sdt(b"HPET", 64);
        bad[36..56].copy_from_slice(&b[36..56]);
        fix(&mut bad[..64]);
        assert!(parse_hpet(&bad[..64]).is_err(), "length 64");
    }

    #[test]
    fn proof7_fadt_hpet_sdt_reserved_and_ranges_walked() {
        // FADT byte 44 is reserved; flags bits past 21 and IAPC
        // bits past 5 are reserved; alarm/century fields are RTC
        // indices with defined ranges (0 = absent).
        for (why, off, val) in [
            ("reserved byte 44", 44usize, 1u8),
            ("day alarm 32", 106, 32),
            ("month alarm 13", 107, 13),
        ] {
            let mut bad = fadt();
            bad[off] = val;
            fix(&mut bad);
            assert!(parse_fadt(&bad).is_err(), "{why}");
        }
        let mut bad = fadt();
        bad[112..116].copy_from_slice(&(1u32 << 22).to_le_bytes());
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "flags reserved bit");
        let mut bad = fadt();
        bad[109..111].copy_from_slice(&(1u16 << 6).to_le_bytes());
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "iapc reserved bit");
        // GPE1 base is an event number: multiple of 8, and past
        // the GPE0 events (fixture GPE0_LEN=4 => 16 events) when
        // both blocks are present.
        let mut bad = fadt();
        bad[84..88].copy_from_slice(&0x420u32.to_le_bytes()); // GPE1 block
        bad[93] = 4; // GPE1_LEN
        bad[94] = 8; // base inside GPE0's event range
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "gpe1 base overlaps gpe0 events");
        let mut ok = fadt();
        ok[84..88].copy_from_slice(&0x420u32.to_le_bytes());
        ok[93] = 4;
        ok[94] = 16;
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "sane gpe1");
        // SDT signature/OEM id are printable ASCII labels; a
        // control byte is log-injection material, not a table.
        let mut bad = sdt(b"XSDT", 36);
        bad[11] = 0x1B;
        fix(&mut bad[..36]);
        assert!(parse_sdt(&bad[..36]).is_err(), "oem id control byte");
        // HPET base GAS access size describes the 64-bit block:
        // undefined (0) or qword (4), never a byte access.
        let mut b = sdt(b"HPET", 56);
        let block_id: u32 = 1 | (2 << 8) | (1 << 13) | (0x8086 << 16);
        b[36..40].copy_from_slice(&block_id.to_le_bytes());
        b[41] = 64;
        b[43] = 1;
        b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        b[53..55].copy_from_slice(&0x80u16.to_le_bytes());
        fix(&mut b[..56]);
        assert!(parse_hpet(&b[..56]).is_err(), "hpet access size byte");
    }

    #[test]
    fn proof7_fadt_reserved_and_alias_fields_walked() {
        assert!(parse_fadt(&fadt()).is_ok());
        // Byte 44 is reserved between DSDT and PM profile.
        let mut bad = fadt();
        bad[44] = 1;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "reserved byte 44");
        // FADT flags bits 22..31 are reserved.
        let mut bad = fadt();
        bad[112..116].copy_from_slice(&(1u32 << 22).to_le_bytes());
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "flags reserved bit 22");
        // IAPC boot-arch bits 6..15 are reserved.
        let mut bad = fadt();
        bad[109..111].copy_from_slice(&(1u16 << 6).to_le_bytes());
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "iapc reserved bit 6");
        // Duty offset+width must fit the PM1 control register
        // throttle field (offset 104, width 105; width <= 8 and
        // offset+width <= 16 in the 16-bit PM1_CNT).
        let mut bad = fadt();
        bad[104] = 12;
        bad[105] = 8;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "duty field past PM1_CNT");
        let mut ok = fadt();
        ok[104] = 1;
        ok[105] = 3;
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "sane duty field");
        // GPE1_BASE without a GPE1 block, and a base that is not
        // a multiple of the GPE1 block length, are forged.
        let mut bad = fadt();
        bad[94] = 32;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "gpe1_base without block");
        // Century RTC index: 0 (absent) or a plausible CMOS
        // register; values in the reserved RTC range are bogus.
        let mut bad = fadt();
        bad[108] = 0x0A;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "century in RTC control range");
        let mut ok = fadt();
        ok[108] = 0x32;
        fix(&mut ok);
        assert!(parse_fadt(&ok).is_ok(), "century 0x32");
        // Reset register aliasing PM1a_CNT (0x404) must not be
        // recorded as a register to write on reset.
        let mut bad = fadt();
        bad[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        gas(&mut bad, 116, 1, 8, 0x404);
        bad[128] = 6;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "reset aliases PM1a_CNT");
        // Sleep control GAS aliasing PM1a_CNT likewise.
        let mut bad = fadt();
        gas(&mut bad, 244, 1, 8, 0x404);
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "sleep ctl aliases PM1a_CNT");
        // Sleep control and status aliasing each other.
        let mut bad = fadt();
        gas(&mut bad, 244, 1, 8, 0x430);
        gas(&mut bad, 256, 1, 8, 0x430);
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "sleep ctl/status alias");
    }

    #[test]
    fn proof7_rsdp_xsdt_alias_and_dupes_walked() {
        // RSDT and XSDT naming the same table is forged.
        let mut b = [0u8; 36];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[9..15].copy_from_slice(b"CRABBY");
        b[15] = 2;
        b[16..20].copy_from_slice(&0xF_0000u32.to_le_bytes());
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&0xF_0000u64.to_le_bytes());
        let s: u8 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[8] = 0u8.wrapping_sub(s);
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[32] = 0u8.wrapping_sub(s);
        assert!(parse_rsdp(&b).is_err(), "rsdt == xsdt");
        // Duplicate XSDT entries: second occurrence is not a
        // distinct table to chase.
        let mut b = sdt(b"XSDT", 52);
        b[36..44].copy_from_slice(&0xF_1000u64.to_le_bytes());
        b[44..52].copy_from_slice(&0xF_1000u64.to_le_bytes());
        fix(&mut b[..52]);
        assert_eq!(xsdt_entry(&b[..52], 0), Some(0xF_1000));
        assert_eq!(xsdt_entry(&b[..52], 1), None, "duplicate xsdt entry");
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_sdt_labels_gas_io_and_fadt_sci_walked() {
        // OEM table id / creator id are printable labels.
        let mut b = [0u8; 36];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&36u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        b[16] = 0x01; // OEM table id control byte
        fix(&mut b[..36]);
        assert!(parse_sdt(&b).is_err(), "OEM table id control");
        let mut b = [0u8; 36];
        b[0..4].copy_from_slice(b"XSDT");
        b[4..8].copy_from_slice(&36u32.to_le_bytes());
        b[8] = 1;
        b[10..16].copy_from_slice(b"CRABBY");
        b[28] = 0x7F; // creator id DEL
        fix(&mut b[..36]);
        assert!(parse_sdt(&b).is_err(), "creator id DEL");
        // System-I/O GAS past the 64K port space, and a
        // misaligned system-memory qword access.
        let mut gas = [0u8; 12];
        gas[0] = 1;
        gas[1] = 8;
        gas[3] = 1;
        gas[4..12].copy_from_slice(&0x1_0000u64.to_le_bytes());
        assert!(decode_gas(&gas).is_none(), "IO GAS past port space");
        let mut gas = [0u8; 12];
        gas[0] = 0;
        gas[1] = 64;
        gas[3] = 4;
        gas[4..12].copy_from_slice(&0x1004u64.to_le_bytes());
        assert!(decode_gas(&gas).is_none(), "misaligned qword GAS");
        // FADT with SCI interrupt 0 (the timer IRQ, never SCI)
        // and SMI enable/disable claiming the same value.
        let mut bad = fadt();
        bad[46..48].copy_from_slice(&0u16.to_le_bytes());
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "SCI 0");
        let mut bad = fadt();
        bad[52] = 0xA0;
        bad[53] = 0xA0;
        fix(&mut bad);
        assert!(parse_fadt(&bad).is_err(), "acpi enable == disable");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn fix(b: &mut [u8]) {
        b[9] = 0;
        let s: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(s);
    }
    fn fadt() -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&276u32.to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0x7FFE_0000u32.to_le_bytes());
        b[45] = 1;
        b[46..48].copy_from_slice(&9u16.to_le_bytes());
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x608u32.to_le_bytes());
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[109..111].copy_from_slice(&3u16.to_le_bytes());
        b[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        b[116] = 1;
        b[117] = 8;
        b[119] = 1;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[128] = 6;
        fix(&mut b);
        b
    }
    #[test]
    fn proof15_fadt_smi_alias_and_hpet_vendor() {
        assert!(parse_fadt(&fadt()).is_ok(), "valid FADT");
        // SMI command port aliasing PM1a control: writing the
        // ACPI-enable value would drive the control register.
        let mut b = fadt();
        b[48..52].copy_from_slice(&0x604u32.to_le_bytes());
        fix(&mut b);
        assert_eq!(
            parse_fadt(&b),
            Err(AcpiError::BadLength),
            "SMI alias PM1a_CNT"
        );
        // SMI aliasing the reset register likewise.
        let mut b = fadt();
        b[48..52].copy_from_slice(&0xCF9u32.to_le_bytes());
        fix(&mut b);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength), "SMI alias reset");
        // HPET vendor 0 / 0xFFFF is not a PCI vendor identity.
        for vendor in [0u32, 0xFFFF] {
            let mut b = [0u8; 56];
            b[0..4].copy_from_slice(b"HPET");
            b[4..8].copy_from_slice(&56u32.to_le_bytes());
            b[8] = 1;
            b[10..16].copy_from_slice(b"CRABBY");
            b[36..40].copy_from_slice(&((vendor << 16) | 0xA201).to_le_bytes());
            b[41] = 64;
            b[44..52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
            b[53..55].copy_from_slice(&0x80u16.to_le_bytes());
            fix(&mut b);
            assert_eq!(
                parse_hpet(&b),
                Err(AcpiError::BadLength),
                "HPET vendor {vendor:#x}"
            );
            let reg = ((0x05F5_E100u64) << 32) | ((vendor as u64) << 16) | 0xA201;
            assert_eq!(
                parse_hpet_capabilities(reg),
                None,
                "HPET caps vendor {vendor:#x}"
            );
        }
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;

    fn fix_checksum(b: &mut [u8]) {
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
    }

    fn make_fadt() -> [u8; 276] {
        let mut b = [0u8; 276];
        b[0..4].copy_from_slice(b"FACP");
        b[4..8].copy_from_slice(&276u32.to_le_bytes());
        b[8] = 6;
        b[10..16].copy_from_slice(b"CRABBY");
        b[36..40].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
        b[40..44].copy_from_slice(&0x7FFE_0000u32.to_le_bytes());
        b[45] = 1;
        b[46..48].copy_from_slice(&9u16.to_le_bytes());
        b[48..52].copy_from_slice(&0xB2u32.to_le_bytes());
        b[52] = 0xA0;
        b[53] = 0xA1;
        b[56..60].copy_from_slice(&0x600u32.to_le_bytes());
        b[64..68].copy_from_slice(&0x604u32.to_le_bytes());
        b[76..80].copy_from_slice(&0x608u32.to_le_bytes());
        b[88] = 4;
        b[89] = 2;
        b[91] = 4;
        b[109..111].copy_from_slice(&0x0003u16.to_le_bytes());
        b[112..116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        b[116] = 1;
        b[117] = 8;
        b[119] = 1;
        b[120..128].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[128] = 0x06;
        b[132..140].copy_from_slice(&0x1_7FFF_0000u64.to_le_bytes());
        b[140..148].copy_from_slice(&0x1_7FFE_0000u64.to_le_bytes());
        fix_checksum(&mut b);
        b
    }

    fn set_gas(b: &mut [u8; 276], off: usize, space: u8, width: u8, access: u8, addr: u64) {
        b[off] = space;
        b[off + 1] = width;
        b[off + 2] = 0;
        b[off + 3] = access;
        b[off + 4..off + 12].copy_from_slice(&addr.to_le_bytes());
        fix_checksum(b);
    }

    #[test]
    fn x_block_gas_access_wider_than_block_rejected() {
        // X_PM1b_EVT (160): 4-byte block, qword access would
        // touch the adjacent registers; gas_at refuses this
        // shape for PM1a, x_block must too.
        let mut b = make_fadt();
        set_gas(&mut b, 160, 1, 32, 4, 0x610);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength));
        // Sane word access to the same block parses.
        let mut b = make_fadt();
        set_gas(&mut b, 160, 1, 32, 2, 0x610);
        assert!(parse_fadt(&b).is_ok());
        // X_PM2_CNT (196): 1-byte block at an odd system-memory
        // address with word access (wider than the block and
        // misaligned for the access width).
        let mut b = make_fadt();
        b[90] = 1;
        set_gas(&mut b, 196, 0, 8, 2, 0xFED1_0001);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength));
    }

    #[test]
    fn x_block_gpe_gas_width_must_be_real() {
        // X_GPE0 (220) with a 16-byte block: the width check
        // was skipped past 8 bytes, so width 0 / 72 (no such
        // register) parsed as a described GPE block.
        for width in [0u8, 72] {
            let mut b = make_fadt();
            b[92] = 16;
            b[94] = 128; // GPE1 base past GPE0 events; no GPE1 block
            set_gas(&mut b, 220, 0, width, 0, 0xFED1_0000);
            // GPE1 absent requires base 0; keep that rule out
            // of this case by using base 0 (checked separately).
            b[94] = 0;
            fix_checksum(&mut b);
            assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength), "width {width}");
        }
        let mut b = make_fadt();
        b[92] = 16;
        set_gas(&mut b, 220, 0, 64, 0, 0xFED1_0000);
        assert!(parse_fadt(&b).is_ok());
    }

    #[test]
    fn x_only_block_lengths_validated_like_legacy() {
        // No legacy PM1a event port, X_ form present, but the
        // declared event-block length is 1: PM1 event blocks
        // split into status/enable halves (even, >= 4). The
        // length rule only ran for legacy ports.
        let mut b = make_fadt();
        b[56..60].copy_from_slice(&0u32.to_le_bytes());
        b[88] = 1;
        set_gas(&mut b, 148, 1, 8, 1, 0x600);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength));
        // Odd GPE0 length with only the X_ form present.
        let mut b = make_fadt();
        b[92] = 3;
        set_gas(&mut b, 220, 1, 24, 1, 0x620);
        assert_eq!(parse_fadt(&b), Err(AcpiError::BadLength));
        // Sane X-only PM1a event block still parses.
        let mut b = make_fadt();
        b[56..60].copy_from_slice(&0u32.to_le_bytes());
        set_gas(&mut b, 148, 1, 32, 2, 0x600);
        assert!(parse_fadt(&b).is_ok());
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    fn gas(space: u8, width: u8, access: u8, addr: u64) -> [u8; 12] {
        let mut g = [0u8; 12];
        g[0] = space;
        g[1] = width;
        g[3] = access;
        g[4..12].copy_from_slice(&addr.to_le_bytes());
        g
    }

    #[test]
    fn proof28_gas_reserved_address_spaces_rejected() {
        // Defined GAS spaces are 0x00..=0x0A, 0x7F (FFH) and
        // 0x80..=0xBF (OEM); the rest are reserved encodings a
        // caller must not treat as a register it can drive.
        for space in [0x0Bu8, 0x40, 0x7E, 0xC0, 0xFF] {
            assert_eq!(
                decode_gas(&gas(space, 8, 1, 0x1000)),
                None,
                "space {space:#x}"
            );
        }
        for space in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0A, 0x7F, 0x80, 0xBF] {
            assert!(
                decode_gas(&gas(space, 8, 1, 0x1000)).is_some(),
                "space {space:#x}"
            );
        }
    }

    #[test]
    fn proof28_gas_io_access_must_fit_port_space() {
        // A word access at the last port wraps the 64K I/O space.
        assert_eq!(decode_gas(&gas(1, 16, 2, 0xFFFF)), None);
        assert!(decode_gas(&gas(1, 16, 2, 0xFFFE)).is_some());
        assert!(decode_gas(&gas(1, 8, 1, 0xFFFF)).is_some());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    fn fix(b: &mut [u8]) {
        b[9] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[9] = 0u8.wrapping_sub(sum);
    }
    #[test]
    fn proof89_table_addresses_beyond_physical_limit_refused() {
        // Table/ECAM addresses at/past 2^52 name no physical
        // memory the paging code can map (paging::ADDR_MASK).
        let mut xsdt = [0u8; 44];
        xsdt[0..4].copy_from_slice(b"XSDT");
        xsdt[4..8].copy_from_slice(&44u32.to_le_bytes());
        xsdt[8] = 1;
        xsdt[10..16].copy_from_slice(b"CRABBY");
        xsdt[36..44].copy_from_slice(&(1u64 << 52).to_le_bytes());
        fix(&mut xsdt);
        assert_eq!(xsdt_entry(&xsdt, 0), None);

        let mut mcfg = [0u8; 60];
        mcfg[0..4].copy_from_slice(b"MCFG");
        mcfg[4..8].copy_from_slice(&60u32.to_le_bytes());
        mcfg[8] = 1;
        mcfg[10..16].copy_from_slice(b"CRABBY");
        mcfg[44..52].copy_from_slice(&(1u64 << 52).to_le_bytes());
        fix(&mut mcfg);
        let mut out = [McfgEntry {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 1];
        assert_eq!(parse_mcfg(&mcfg, &mut out), Ok((0, 0)));

        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[9..15].copy_from_slice(b"CRABBY");
        rsdp[15] = 2;
        rsdp[16..20].copy_from_slice(&0x10_0000u32.to_le_bytes());
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&(1u64 << 52).to_le_bytes());
        let sum: u8 = rsdp[..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        rsdp[8] = 0u8.wrapping_sub(sum);
        let sum: u8 = rsdp.iter().fold(0u8, |a, &x| a.wrapping_add(x));
        rsdp[32] = 0u8.wrapping_sub(sum);
        assert!(parse_rsdp(&rsdp).is_err());
    }
}
