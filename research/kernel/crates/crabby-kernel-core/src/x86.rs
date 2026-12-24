//! x86-64 descriptor encoding: GDT, TSS, IDT gates (pure logic).
//!
//! Encoding only — loading these tables (`lgdt`/`lidt`/`ltr`, segment
//! reloads) is inline asm in the boot crate. Keeping the bit layouts
//! here means they are unit-tested on the host, where a wrong access
//! byte is a failing assert instead of a triple fault.

/// Segment selectors in our GDT layout. The order is fixed: null,
/// kernel code/data, user code/data (reserved for a future ring 3;
/// nothing runs there yet), then the 16-byte TSS descriptor.
pub const SEL_NULL: u16 = 0x00;
pub const SEL_KERNEL_CODE: u16 = 0x08;
pub const SEL_KERNEL_DATA: u16 = 0x10;
pub const SEL_USER_CODE: u16 = 0x18 | 3;
pub const SEL_USER_DATA: u16 = 0x20 | 3;
pub const SEL_TSS: u16 = 0x28;

/// IST indices (1-based in the IDT gate; 0 means "use the normal
/// stack"). Double fault gets its own stack so a kernel stack
/// overflow reports instead of triple-faulting; NMI likewise.
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;

/// Interrupt vectors we assign. 0..=31 are CPU exceptions; hardware
/// IRQs start at 0x20 so they never collide with exceptions (the
/// legacy PIC is remapped there too, then fully masked).
pub const VEC_TIMER: u8 = 0x20;
pub const VEC_KEYBOARD: u8 = 0x21;
pub const VEC_APIC_ERROR: u8 = 0xFE;
pub const VEC_SPURIOUS: u8 = 0xFF;
/// Syscall gate: `int 0x80`, the one IDT entry ring 3 may invoke
/// (DPL 3). Chosen over SYSCALL/SYSRET for this rung: it reuses the
/// interrupt-frame path (full register save, TSS stack switch,
/// IF cleared by the interrupt gate) with zero new entry asm, at
/// the cost of speed. Migrating to SYSCALL is a documented later
/// rung (docs/USERSPACE.md) once per-CPU GS state exists.
pub const VEC_SYSCALL: u8 = 0x80;

/// Encode one 8-byte GDT segment descriptor. In long mode base/limit
/// are mostly ignored for code/data, but we still encode the
/// canonical flat values firmware and other kernels use.
pub fn gdt_segment(base: u32, limit: u32, access: u8, flags: u8) -> u64 {
    // Limit is 20 bits; a larger value truncated to a small limit
    // instead of saturating at the encodable maximum.
    let limit = limit.min(0xF_FFFF);
    let mut d: u64 = 0;
    d |= (limit as u64) & 0xFFFF;
    d |= ((base as u64) & 0x00FF_FFFF) << 16;
    d |= (access as u64) << 40;
    d |= (((limit as u64) >> 16) & 0xF) << 48;
    d |= ((flags as u64) & 0xF) << 52;
    d |= (((base as u64) >> 24) & 0xFF) << 56;
    d
}

/// The fixed part of our GDT: null, kernel code/data, user code/data.
/// Access bytes: present | DPL | S=1 | type. Code type 0xA
/// (execute/read), data type 0x2 (read/write). Flags: G=1, L=1 for
/// 64-bit code (0xA); G=1, D/B=1 for data (0xC).
pub fn gdt_fixed_entries() -> [u64; 5] {
    [
        0,                                   // null
        gdt_segment(0, 0xF_FFFF, 0x9A, 0xA), // kernel code
        gdt_segment(0, 0xF_FFFF, 0x92, 0xC), // kernel data
        gdt_segment(0, 0xF_FFFF, 0xFA, 0xA), // user code (DPL 3)
        gdt_segment(0, 0xF_FFFF, 0xF2, 0xC), // user data (DPL 3)
    ]
}

/// Encode the 16-byte TSS descriptor (system segment, type 9 =
/// available 64-bit TSS) as two u64 slots.
pub fn gdt_tss_descriptor(base: u64, limit: u32) -> [u64; 2] {
    // The TSS is 104 bytes and its iomap_base (104) must lie
    // outside the segment limit, or ring-3 port access is
    // decided by bytes past the TSS. Never claim more. A null/
    // non-canonical base or a limit below the TSS size encodes
    // a missing descriptor, not a present-but-broken TSS.
    if base < 0x10_0000 || !matches!(base >> 47, 0 | 0x1_FFFF) || limit < 103 {
        return [0, 0];
    }
    let low = gdt_segment(base as u32, limit.min(103), 0x89, 0x0);
    let high = base >> 32;
    [low, high]
}

/// 64-bit Task State Segment, as raw bytes with safe accessors.
///
/// The hardware layout is *not* naturally aligned: RSP0 lives at
/// byte offset 4 and IST1 at offset 36 (Intel SDM, TSS format in
/// 64-bit mode). A naive `#[repr(C)]` struct with `u64` fields
/// pads RSP0 to offset 8, so the CPU reads a shifted, non-canonical
/// stack pointer and the first ring transition dies with #SS(0) —
/// exactly the bug the first userspace boot caught (the IST stacks
/// were likewise shifted and would have failed on double fault).
/// Byte-array storage + explicit offsets makes the layout exact
/// and stays within this crate's `forbid(unsafe_code)`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Tss {
    bytes: [u8; 104],
}

/// A stack top the CPU can actually load: nonzero, canonical
/// (bits 47..64 are a sign extension of bit 47), and 16-byte
/// aligned — the entry path's frame layout assumes the SysV
/// stack alignment the CPU does not itself enforce on RSP0/IST.
fn is_canonical_stack_top(value: u64) -> bool {
    // Also above the low 1 MiB reserve: a kernel stack there
    // aliases the IVT/BDA/legacy ROM area.
    value >= 0x10_0000 && value % 16 == 0 && matches!(value >> 47, 0 | 0x1_FFFF)
}

impl Tss {
    pub const RSP0_OFFSET: usize = 4;
    pub const IST1_OFFSET: usize = 36;
    pub const IOMAP_BASE_OFFSET: usize = 102;

    pub const fn new() -> Self {
        let mut tss = Tss { bytes: [0; 104] };
        // No I/O permission bitmap: point past the end of the TSS
        // so every port access from ring 3 faults.
        tss.bytes[Self::IOMAP_BASE_OFFSET] = 104;
        tss
    }

    fn write_u64(&mut self, offset: usize, value: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn read_u64(&self, offset: usize) -> u64 {
        u64::from_le_bytes(self.bytes[offset..offset + 8].try_into().unwrap())
    }

    pub fn set_rsp0(&mut self, value: u64) {
        // The CPU loads this on every ring transition: a null
        // or non-canonical stack top faults there, so refuse
        // it here and keep the previous value.
        if is_canonical_stack_top(value) {
            self.write_u64(Self::RSP0_OFFSET, value);
        }
    }
    pub fn rsp0(&self) -> u64 {
        self.read_u64(Self::RSP0_OFFSET)
    }
    /// IST index is 1-based, matching the IDT gate encoding.
    /// Out-of-range indices are ignored / read as 0 rather than
    /// panicking on a slice index (index 0 underflowed usize).
    pub fn set_ist(&mut self, index: u8, value: u64) {
        if (1..=7).contains(&index) && is_canonical_stack_top(value) {
            self.write_u64(Self::IST1_OFFSET + (index as usize - 1) * 8, value);
        }
    }
    pub fn ist(&self, index: u8) -> u64 {
        if (1..=7).contains(&index) {
            self.read_u64(Self::IST1_OFFSET + (index as usize - 1) * 8)
        } else {
            0
        }
    }
    pub fn iomap_base(&self) -> u16 {
        u16::from_le_bytes(
            self.bytes[Self::IOMAP_BASE_OFFSET..Self::IOMAP_BASE_OFFSET + 2]
                .try_into()
                .unwrap(),
        )
    }
}

impl Default for Tss {
    fn default() -> Self {
        Self::new()
    }
}

/// One 16-byte IDT gate descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct IdtGate {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub type_attr: u8,
    pub offset_mid: u16,
    pub offset_high: u32,
    pub reserved: u32,
}

impl IdtGate {
    pub const fn missing() -> Self {
        IdtGate {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// Interrupt gate (0x8E: present, DPL 0, type 0xE): clears IF on
    /// entry, which is what we want for exceptions and IRQs alike —
    /// no nested interrupts until a scheduler exists to reason
    /// about them.
    pub fn interrupt(handler: u64, selector: u16, ist: u8) -> Self {
        // A present gate to handler 0 or through the null
        // selector triple-faults on its vector; encode missing
        // instead of reporting a ready handler.
        // Handler must be canonical and the selector the kernel
        // code segment: a data/TSS/out-of-GDT selector faults on
        // delivery, and the user code selector would deliver the
        // handler at ring 3 (CPL becomes the descriptor's DPL),
        // without the kernel stack switch.
        if handler < 0x10_0000
            || !matches!(handler >> 47, 0 | 0x1_FFFF)
            || selector != SEL_KERNEL_CODE
        {
            return IdtGate::missing();
        }
        IdtGate {
            offset_low: handler as u16,
            selector,
            // An out-of-range IST must not alias a real IST stack
            // (9 & 7 == 1, the double-fault stack); 0 = normal stack.
            ist: if ist <= 7 { ist } else { 0 },
            type_attr: 0x8E,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }

    /// Interrupt gate callable from ring 3 (type_attr 0xEE: present,
    /// DPL 3, interrupt gate). Only the syscall vector gets this;
    /// every other gate stays DPL 0 so user code cannot invoke IRQ
    /// or exception handlers directly.
    pub fn interrupt_user(handler: u64, selector: u16, ist: u8) -> Self {
        let mut gate = Self::interrupt(handler, selector, ist);
        // Do not resurrect a missing (handlerless) gate as a
        // present ring-3-callable one.
        if gate.is_present() {
            gate.type_attr = 0xEE;
        }
        gate
    }

    pub fn dpl(&self) -> u8 {
        (self.type_attr >> 5) & 0b11
    }

    pub fn handler_addr(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    /// Present *and deliverable*: the fields are pub, so a
    /// hand-built gate must satisfy the same rules
    /// [`Self::interrupt`] encodes -- canonical non-zero
    /// handler, kernel-code selector, in-range IST, an
    /// interrupt-gate type_attr (DPL 0 or the syscall DPL 3),
    /// zero reserved dword -- or its vector faults/misdelivers
    /// instead of running a handler.
    pub fn is_present(&self) -> bool {
        let handler = self.handler_addr();
        handler >= 0x10_0000
            && matches!(handler >> 47, 0 | 0x1_FFFF)
            && self.selector == SEL_KERNEL_CODE
            && self.ist <= 7
            && matches!(self.type_attr, 0x8E | 0xEE)
            && self.reserved == 0
    }
}

/// The 10-byte pseudo-descriptor `lgdt`/`lidt` consume. Packed:
/// limit first, then the 64-bit base at offset 2.
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

impl DescriptorTablePointer {
    pub fn new(base: u64, byte_len: usize) -> Self {
        DescriptorTablePointer {
            // byte_len 0 underflowed; >64 KiB truncated the limit
            // to a small value. Saturate both ends instead.
            limit: byte_len.saturating_sub(1).min(u16::MAX as usize) as u16,
            base,
        }
    }

    /// Validated form: canonical non-zero base, non-empty table
    /// whose length is a whole number of `entry_size` entries
    /// and fits the 16-bit limit. `None` instead of a pointer
    /// the CPU would fault or truncate on load.
    pub fn checked(base: u64, byte_len: usize, entry_size: usize) -> Option<Self> {
        if base < 0x10_0000
            || !matches!(base >> 47, 0 | 0x1_FFFF)
            || byte_len == 0
            || entry_size == 0
            || byte_len % entry_size != 0
            || byte_len - 1 > u16::MAX as usize
        {
            return None;
        }
        Some(Self::new(base, byte_len))
    }
}

/// Whether the CPU pushes an error code for this exception vector.
/// Getting this wrong in the stub shifts the whole interrupt frame,
/// so it lives here with a test rather than in asm comments.
pub fn exception_has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

pub fn exception_name(vector: u8) -> &'static str {
    match vector {
        0 => "divide error",
        1 => "debug",
        2 => "NMI",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound range",
        6 => "invalid opcode",
        7 => "device not available",
        8 => "double fault",
        10 => "invalid TSS",
        11 => "segment not present",
        12 => "stack fault",
        13 => "general protection",
        14 => "page fault",
        16 => "x87 floating point",
        17 => "alignment check",
        18 => "machine check",
        19 => "SIMD floating point",
        20 => "virtualization",
        21 => "control protection",
        29 => "virtualization communication",
        30 => "security exception",
        _ => "reserved/unknown exception",
    }
}

/// Decode a page-fault error code into its named bits, for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFaultError {
    pub present: bool,
    pub write: bool,
    pub user: bool,
    pub reserved_write: bool,
    pub instruction_fetch: bool,
    /// Bit 5: protection-key violation.
    pub protection_key: bool,
    /// Bit 6: shadow-stack access.
    pub shadow_stack: bool,
    /// Bit 7: HLAT paging.
    pub hlat: bool,
    /// Bit 15: SGX violation.
    pub sgx: bool,
}

pub fn decode_page_fault_error(code: u64) -> PageFaultError {
    PageFaultError {
        present: code & 1 != 0,
        write: code & 2 != 0,
        user: code & 4 != 0,
        reserved_write: code & 8 != 0,
        instruction_fetch: code & 16 != 0,
        protection_key: code & (1 << 5) != 0,
        shadow_stack: code & (1 << 6) != 0,
        hlat: code & (1 << 7) != 0,
        sgx: code & (1 << 15) != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdt_fixed_entries_are_canonical() {
        let g = gdt_fixed_entries();
        assert_eq!(g[0], 0);
        // The well-known flat long-mode descriptors.
        assert_eq!(g[1], 0x00AF_9A00_0000_FFFF); // kernel code
        assert_eq!(g[2], 0x00CF_9200_0000_FFFF); // kernel data
        assert_eq!(g[3], 0x00AF_FA00_0000_FFFF); // user code
        assert_eq!(g[4], 0x00CF_F200_0000_FFFF); // user data
    }

    #[test]
    fn tss_descriptor_encodes_base_and_limit() {
        let base = 0x0000_7FFF_1234_5000u64;
        let [low, high] = gdt_tss_descriptor(base, 103);
        assert_eq!(low & 0xFFFF, 103); // limit low
        assert_eq!((low >> 16) & 0xFF_FFFF, 0x34_5000); // base low 24
        assert_eq!((low >> 40) & 0xFF, 0x89); // present, type 9
        assert_eq!((low >> 56) & 0xFF, 0x12); // base bits 24..32
        assert_eq!(high, 0x7FFF); // base bits 32..64
                                  // 104 bytes of fields, rounded to 112 by 8-byte alignment;
                                  // the descriptor limit uses size_of-1 so this is exact.
        assert_eq!(core::mem::size_of::<Tss>(), 104);
        assert_eq!(Tss::new().iomap_base(), 104);
    }

    #[test]
    fn idt_gate_round_trips_handler() {
        let handler = 0xFFFF_8000_1234_5678u64;
        let gate = IdtGate::interrupt(handler, SEL_KERNEL_CODE, IST_DOUBLE_FAULT);
        assert_eq!(gate.handler_addr(), handler);
        assert_eq!(gate.selector, 0x08);
        assert_eq!(gate.ist, 1);
        assert_eq!(gate.type_attr, 0x8E);
        assert!(gate.is_present());
        assert!(!IdtGate::missing().is_present());
        assert_eq!(core::mem::size_of::<IdtGate>(), 16);
    }

    #[test]
    fn descriptor_table_pointer_layout() {
        let p = DescriptorTablePointer::new(0x1234_5000, 7 * 8);
        assert_eq!(core::mem::size_of::<DescriptorTablePointer>(), 10);
        let limit = p.limit;
        let base = p.base;
        assert_eq!(limit, 55);
        assert_eq!(base, 0x1234_5000);
    }

    #[test]
    fn error_code_vectors() {
        for v in [8u8, 10, 11, 12, 13, 14, 17, 21] {
            assert!(exception_has_error_code(v), "vector {v}");
        }
        for v in [0u8, 1, 2, 3, 6, 7, 16, 18, 32, 0x20, 0xFF] {
            assert!(!exception_has_error_code(v), "vector {v}");
        }
    }

    #[test]
    fn page_fault_error_decode() {
        // Supervisor read of a non-present page (our guard-page test).
        let e = decode_page_fault_error(0);
        assert!(!e.present && !e.write && !e.user);
        // User write to present page, instruction fetch.
        let e = decode_page_fault_error(1 | 2 | 4 | 16);
        assert!(e.present && e.write && e.user && e.instruction_fetch);
    }

    #[test]
    fn syscall_gate_is_the_only_user_gate() {
        let g = IdtGate::interrupt_user(0x1234_5000, SEL_KERNEL_CODE, 0);
        assert_eq!(g.type_attr, 0xEE);
        assert_eq!(g.dpl(), 3);
        assert_eq!(g.handler_addr(), 0x1234_5000);
        assert_eq!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 0).dpl(), 0);
        assert_eq!(VEC_SYSCALL, 0x80);
        // User selectors carry RPL 3 over the DPL-3 descriptors.
        assert_eq!(SEL_USER_CODE, 0x1B);
        assert_eq!(SEL_USER_DATA, 0x23);
    }

    #[test]
    fn tss_field_offsets_match_hardware_layout() {
        // Regression test for the #SS(0) on first ring transition:
        // RSP0 must be at byte 4, IST1 at byte 36 — not at the
        // naturally-aligned offsets a repr(C) u64 struct would use.
        let mut tss = Tss::new();
        tss.set_rsp0(0xFFFF_8000_0001_1000);
        tss.set_ist(IST_DOUBLE_FAULT, 0xFFFF_8000_0002_0000);
        tss.set_ist(IST_NMI, 0xFFFF_8000_0003_0000);
        assert_eq!(tss.rsp0(), 0xFFFF_8000_0001_1000);
        assert_eq!(tss.ist(IST_DOUBLE_FAULT), 0xFFFF_8000_0002_0000);
        assert_eq!(tss.ist(IST_NMI), 0xFFFF_8000_0003_0000);
        // Raw bytes: what the CPU actually reads.
        assert_eq!(&tss.bytes[4..12], &0xFFFF_8000_0001_1000u64.to_le_bytes());
        assert_eq!(&tss.bytes[36..44], &0xFFFF_8000_0002_0000u64.to_le_bytes());
        assert_eq!(&tss.bytes[44..52], &0xFFFF_8000_0003_0000u64.to_le_bytes());
    }

    #[test]
    fn hostile_indices_and_lengths_do_not_panic_or_alias() {
        let mut tss = Tss::new();
        tss.set_ist(0, 0xDEAD);
        tss.set_ist(8, 0xDEAD);
        tss.set_ist(255, 0xDEAD);
        assert_eq!(tss.ist(0), 0);
        assert_eq!(tss.ist(8), 0);
        assert_eq!(tss.ist(IST_DOUBLE_FAULT), 0);
        let limit = DescriptorTablePointer::new(0x1000, 0).limit;
        assert_eq!(limit, 0);
        let limit = DescriptorTablePointer::new(0x1000, 0x1_0000).limit;
        assert_eq!(limit, u16::MAX);
        let limit = DescriptorTablePointer::new(0x1000, usize::MAX).limit;
        assert_eq!(limit, u16::MAX);
        // IST 9 must not alias IST 1 (double-fault stack).
        assert_eq!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 9).ist, 0);
        assert_eq!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 7).ist, 7);
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    use super::*;

    #[test]
    fn tss_descriptor_limit_never_claims_past_the_tss() {
        // A limit past 103 tells the CPU the I/O permission
        // bitmap (iomap_base = 104) lives inside the segment,
        // so ring-3 port access would be decided by whatever
        // bytes follow the TSS in memory.
        for limit in [104, 4096, 0xF_FFFF, u32::MAX] {
            let [low, _] = gdt_tss_descriptor(0x10_0000, limit);
            let encoded = (low & 0xFFFF) | (((low >> 48) & 0xF) << 16);
            assert_eq!(encoded, 103, "limit {limit}");
        }
        let [low, _] = gdt_tss_descriptor(0x10_0000, 103);
        assert_eq!(low & 0xFFFF, 103);
    }

    #[test]
    fn present_idt_gate_needs_a_handler_and_selector() {
        // A present gate to handler 0 (or through the null
        // selector) is a triple fault waiting for its vector,
        // reported as ready. It must encode as missing.
        assert!(!IdtGate::interrupt(0, SEL_KERNEL_CODE, 0).is_present());
        assert!(!IdtGate::interrupt(0x10_0000, SEL_NULL, 0).is_present());
        assert!(!IdtGate::interrupt_user(0, SEL_KERNEL_CODE, 0).is_present());
        assert!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 0).is_present());
    }

    #[test]
    fn tss_stacks_reject_null_and_noncanonical() {
        // RSP0/IST are loaded by the CPU on ring transitions and
        // double fault: a null or non-canonical value written
        // here faults there instead of being refused here.
        let mut tss = Tss::new();
        tss.set_rsp0(0xFFFF_8000_0001_1000);
        tss.set_rsp0(0);
        assert_eq!(tss.rsp0(), 0xFFFF_8000_0001_1000);
        tss.set_rsp0(0x0000_8000_0000_0000); // non-canonical hole
        assert_eq!(tss.rsp0(), 0xFFFF_8000_0001_1000);
        tss.set_ist(IST_DOUBLE_FAULT, 0xFFFF_8000_0002_0000);
        tss.set_ist(IST_DOUBLE_FAULT, 0);
        assert_eq!(tss.ist(IST_DOUBLE_FAULT), 0xFFFF_8000_0002_0000);
        // Canonical user-half and kernel-half tops still write.
        tss.set_rsp0(0x0000_7FFF_FFFF_0000);
        assert_eq!(tss.rsp0(), 0x0000_7FFF_FFFF_0000);
    }

    #[test]
    fn error_code_vectors_have_names() {
        for v in 0..32u8 {
            if exception_has_error_code(v) {
                assert_ne!(exception_name(v), "reserved/unknown exception", "v{v}");
            }
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn idt_gate_rejects_user_code_selector() {
        // A gate naming the DPL-3 code descriptor would deliver the
        // handler at ring 3; only the kernel code selector is valid.
        assert!(!IdtGate::interrupt(0x10_0000, SEL_USER_CODE, 0).is_present());
        assert!(!IdtGate::interrupt_user(0x1000, SEL_USER_CODE, 0).is_present());
        assert!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 0).is_present());
        assert!(IdtGate::interrupt_user(0x10_0000, SEL_KERNEL_CODE, 0).is_present());
    }

    #[test]
    fn stack_tops_must_be_16_byte_aligned() {
        let mut tss = Tss::new();
        tss.set_rsp0(0xFFFF_8000_0001_1001);
        assert_eq!(tss.rsp0(), 0);
        tss.set_rsp0(0xFFFF_8000_0001_1008);
        assert_eq!(tss.rsp0(), 0);
        tss.set_rsp0(0xFFFF_8000_0001_1000);
        assert_eq!(tss.rsp0(), 0xFFFF_8000_0001_1000);
        tss.set_ist(IST_DOUBLE_FAULT, 0xFFFF_8000_0002_0004);
        assert_eq!(tss.ist(IST_DOUBLE_FAULT), 0);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn hand_built_gate_is_present_only_if_deliverable() {
        // IdtGate fields are pub: is_present must not vouch for
        // a gate interrupt() would have refused to encode --
        // handler 0 / non-canonical, a non-kernel-code
        // selector, an out-of-range IST, a reserved type_attr,
        // or a nonzero reserved dword all fault or misdeliver
        // on the vector instead of running a handler.
        let good = IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 1);
        assert!(good.is_present());
        assert!(IdtGate::interrupt_user(0x10_0000, SEL_KERNEL_CODE, 0).is_present());
        let mut g = good;
        g.offset_low = 0;
        g.offset_mid = 0;
        g.offset_high = 0;
        assert!(!g.is_present(), "handler 0");
        let mut g = good;
        g.offset_high = 0x0000_8000; // non-canonical handler
        assert!(!g.is_present(), "non-canonical handler");
        let mut g = good;
        g.selector = SEL_USER_CODE;
        assert!(!g.is_present(), "user selector");
        let mut g = good;
        g.ist = 9;
        assert!(!g.is_present(), "IST out of range");
        let mut g = good;
        g.type_attr = 0x8F; // present trap gate, not interrupt
        assert!(!g.is_present(), "trap gate type");
        let mut g = good;
        g.reserved = 1;
        assert!(!g.is_present(), "reserved dword");
    }
}

#[cfg(test)]
mod proof30b_tests {
    use super::*;
    #[test]
    fn proof30b_page_fault_error_high_bits_decoded() {
        let e = decode_page_fault_error((1 << 5) | (1 << 6) | (1 << 7) | (1 << 15));
        assert!(e.protection_key && e.shadow_stack && e.hlat && e.sgx);
        let e = decode_page_fault_error(0);
        assert!(!e.protection_key && !e.shadow_stack && !e.hlat && !e.sgx);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_low_memory_stack_handler_table_addresses_refused() {
        // The low 1 MiB is the reserved real-mode area
        // (memmap::LOW_MEMORY_RESERVE_END): a kernel stack,
        // interrupt handler, TSS, or descriptor table there
        // aliases IVT/BDA/legacy ROM, not kernel memory.
        let mut tss = Tss::new();
        tss.set_rsp0(0x1000);
        assert_eq!(tss.rsp0(), 0);
        tss.set_ist(IST_DOUBLE_FAULT, 0x1000);
        assert_eq!(tss.ist(IST_DOUBLE_FAULT), 0);
        assert!(!IdtGate::interrupt(0x1000, SEL_KERNEL_CODE, 0).is_present());
        let hand_built = IdtGate {
            offset_low: 0x1000,
            selector: SEL_KERNEL_CODE,
            ist: 0,
            type_attr: 0x8E,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        };
        assert!(!hand_built.is_present());
        assert_eq!(gdt_tss_descriptor(0x1000, 103), [0, 0]);
        assert!(DescriptorTablePointer::checked(0x1000, 64, 8).is_none());
        // At the reserve end is fine.
        assert!(IdtGate::interrupt(0x10_0000, SEL_KERNEL_CODE, 0).is_present());
    }
}
