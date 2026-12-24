//! UEFI memory-map classification, sanitization, and a first frame
//! allocator.
//!
//! The UEFI memory map is the kernel's first source of truth about
//! physical memory, and it is messier than it looks: entries are
//! unsorted, adjacent entries of the same type are common, and types
//! like BootServicesCode become usable only *after* ExitBootServices.
//! This module turns raw descriptors into a sorted, merged region
//! list and answers the two questions early boot actually asks:
//! "how much RAM can I use?" and "give me a free 4 KiB frame".

pub const PAGE_SIZE: u64 = 4096;
/// Frames below 1 MiB are never handed out: real-mode trampolines,
/// the IVT/BDA area, and firmware leftovers live there. (We have no
/// AP trampoline yet; reserving the space now avoids painting
/// ourselves into a corner later.)
pub const LOW_MEMORY_RESERVE_END: u64 = 0x10_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum MemoryKind {
    /// EfiConventionalMemory: free RAM.
    Usable = 0,
    /// Loader/BootServices code+data: reclaimable after
    /// ExitBootServices, but our own image and the memory-map buffer
    /// live in LoaderData, so the frame allocator must not hand these
    /// out until the kernel has copied what it needs. Classified
    /// separately so that decision is explicit, not accidental.
    ReclaimableAfterBoot = 1,
    /// ACPI reclaim memory: usable after parsing ACPI tables.
    AcpiReclaimable = 2,
    /// RuntimeServices code/data, ACPI NVS: must be preserved.
    ReservedRuntime = 3,
    /// MMIO / memory-mapped IO port space: not RAM at all.
    Mmio = 4,
    /// Reserved, unusable, persistent, or unknown type: hands off.
    Reserved = 5,
}

impl MemoryKind {
    /// Map a UEFI `EFI_MEMORY_TYPE` value to our classification.
    /// Unknown/future types are treated as Reserved (fail closed).
    pub fn from_uefi_type(t: u32) -> Self {
        match t {
            7 => MemoryKind::Usable,                           // EfiConventionalMemory
            1 | 2 | 3 | 4 => MemoryKind::ReclaimableAfterBoot, // LoaderCode/Data, BootServicesCode/Data
            9 => MemoryKind::AcpiReclaimable,                  // EfiACPIReclaimMemory
            5 | 6 | 10 => MemoryKind::ReservedRuntime, // RuntimeServicesCode/Data, ACPIMemoryNVS
            11 | 12 => MemoryKind::Mmio,               // MemoryMappedIO, MemoryMappedIOPortSpace
            // 0 Reserved, 8 Unusable, 13 PalCode, 14 PersistentMemory,
            // and anything a future spec adds:
            _ => MemoryKind::Reserved,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub len: u64,
    pub kind: MemoryKind,
}

impl MemoryRegion {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
    pub fn pages(&self) -> u64 {
        self.len / PAGE_SIZE
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizeError {
    /// Two regions overlap with different kinds. Real firmware maps
    /// should not do this; if one does, refusing to guess is safer
    /// than allocating a frame that is also MMIO.
    Overlap { a_start: u64, b_start: u64 },
    /// A region's start+len overflows u64.
    Overflow { start: u64 },
}

/// Sort `regions` by start, drop zero-length entries, and merge
/// adjacent entries of the same kind, in place. Returns the number
/// of live entries; entries past that index are unspecified.
///
/// Same-kind overlaps are merged (harmless); different-kind overlaps
/// are an error.
pub fn sanitize(regions: &mut [MemoryRegion]) -> Result<usize, SanitizeError> {
    for r in regions.iter() {
        if r.len > 0 && r.start.checked_add(r.len).is_none() {
            return Err(SanitizeError::Overflow { start: r.start });
        }
    }
    regions.sort_unstable_by_key(|r| (r.start, r.kind));
    // Overlap precheck before merging: merging overwrites entries,
    // so discovering an overlap mid-merge would leave the caller's
    // slice half-merged on error. Sorted by start, a region
    // overlaps a different kind iff that kind's furthest end so
    // far passes this region's start. On error the slice is
    // sorted but every original entry is intact and retryable.
    let mut max_end = [(0u64, 0u64); 6]; // (furthest end, its start)
    for r in regions.iter() {
        if r.len == 0 {
            continue;
        }
        for (kind, &(end, start)) in max_end.iter().enumerate() {
            if kind != r.kind as usize && end > r.start {
                return Err(SanitizeError::Overlap {
                    a_start: start,
                    b_start: r.start,
                });
            }
        }
        let slot = &mut max_end[r.kind as usize];
        if r.end() > slot.0 {
            *slot = (r.end(), r.start);
        }
    }
    let mut out = 0usize;
    for i in 0..regions.len() {
        let r = regions[i];
        if r.len == 0 {
            continue;
        }
        if out > 0 {
            let prev = regions[out - 1];
            if r.start < prev.end() {
                if r.kind == prev.kind {
                    // Overlapping/adjacent same kind: extend.
                    let new_end = prev.end().max(r.end());
                    regions[out - 1].len = new_end - prev.start;
                    continue;
                }
                return Err(SanitizeError::Overlap {
                    a_start: prev.start,
                    b_start: r.start,
                });
            }
            if r.start == prev.end() && r.kind == prev.kind {
                regions[out - 1].len += r.len;
                continue;
            }
        }
        regions[out] = r;
        out += 1;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemmapDecodeError {
    /// Descriptor size below the v1 descriptor (40) or absurd.
    BadDescriptorSize,
    /// Map size is not a whole number of descriptors.
    PartialDescriptor,
    /// A descriptor's phys+pages*4096 wraps.
    Overflow { start: u64 },
    /// More descriptors than output slots. Truncating would drop
    /// regions (possibly reserved/MMIO) and let the frame
    /// allocator hand out their frames, so this fails closed.
    TooManyRegions { count: usize },
    /// A descriptor field is forged/corrupt: nonzero reserved
    /// padding, unaligned physical start, nonzero virtual start
    /// (pre-SetVirtualAddressMap it is always 0), zero pages,
    /// unknown attribute bits, or an empty map.
    BadDescriptor,
}

/// Decode raw UEFI memory descriptors into `out`. All-or-nothing:
/// on error `out` is untouched, so a caller cannot accidentally
/// sanitize/allocate from a half-decoded map.
pub fn decode_uefi_memory_map(
    bytes: &[u8],
    desc_size: usize,
    out: &mut [MemoryRegion],
) -> Result<usize, MemmapDecodeError> {
    if !(40..=1024).contains(&desc_size) || desc_size % 8 != 0 {
        return Err(MemmapDecodeError::BadDescriptorSize);
    }
    if bytes.is_empty() {
        return Err(MemmapDecodeError::BadDescriptor);
    }
    if bytes.len() % desc_size != 0 {
        return Err(MemmapDecodeError::PartialDescriptor);
    }
    let count = bytes.len() / desc_size;
    if count > out.len() {
        return Err(MemmapDecodeError::TooManyRegions { count });
    }
    // Preflight every descriptor before writing any output.
    let read = |i: usize| {
        let d = &bytes[i * desc_size..i * desc_size + 40];
        let ty = u32::from_le_bytes(d[0..4].try_into().unwrap());
        let phys = u64::from_le_bytes(d[8..16].try_into().unwrap());
        let pages = u64::from_le_bytes(d[24..32].try_into().unwrap());
        let attr = u64::from_le_bytes(d[32..40].try_into().unwrap());
        (ty, phys, pages, attr)
    };
    // Known EFI_MEMORY_* attribute bits: cacheability (0..=4),
    // protection (12..=19), ISA range (44..=59), runtime (63).
    // Anything else is a forged/future attribute we must not
    // silently treat as plain usable RAM.
    const KNOWN_ATTR: u64 = 0x1F | (0xFF << 12) | (0xFFFF << 44) | (1u64 << 63);
    for i in 0..count {
        let d = &bytes[i * desc_size..i * desc_size + 40];
        let virt = u64::from_le_bytes(d[16..24].try_into().unwrap());
        // Bytes 4..8 are reserved padding in
        // EFI_MEMORY_DESCRIPTOR; nonzero is the same forged/
        // corrupt descriptor class as the fields below.
        let padding = u32::from_le_bytes(d[4..8].try_into().unwrap());
        let (_, phys, pages, attr) = read(i);
        if padding != 0
            || phys % PAGE_SIZE != 0
            || virt != 0
            || pages == 0
            || attr & !KNOWN_ATTR != 0
        {
            return Err(MemmapDecodeError::BadDescriptor);
        }
        match pages.checked_mul(PAGE_SIZE) {
            Some(len) if phys.checked_add(len).is_some() => {}
            _ => return Err(MemmapDecodeError::Overflow { start: phys }),
        }
    }
    for i in 0..count {
        let (ty, phys, pages, attr) = read(i);
        out[i] = MemoryRegion {
            start: phys,
            len: pages * PAGE_SIZE,
            // EFI_MEMORY_RUNTIME (bit 63): firmware runtime code
            // expects this preserved whatever the type says; a
            // Conventional+runtime region is not usable RAM.
            // Likewise a Conventional region whose attributes
            // conflict with plain RAM (WP/RP included) — specific-purpose (SP),
            // read-only (RO), non-volatile (NV), CPU-crypto, or
            // cacheability that excludes write-back — is not
            // frame-allocator material, whatever the type says.
            kind: if attr & (1u64 << 63) != 0 {
                MemoryKind::ReservedRuntime
            } else if ty == 7
                && (attr & ((1 << 12) | (1 << 13) | (1 << 15) | (1 << 17) | (1 << 18) | (1 << 19))
                    != 0
                    || (attr & 0x1F != 0 && attr & 0x8 == 0))
            {
                MemoryKind::Reserved
            } else {
                MemoryKind::from_uefi_type(ty)
            },
        };
    }
    Ok(count)
}

pub fn usable_bytes(regions: &[MemoryRegion]) -> u64 {
    // Union length, not a sum: unsanitized overlapping usable
    // regions must not double-count RAM (or overflow the
    // accounting). Endpoint sweep without allocation: between
    // consecutive region endpoints coverage is constant.
    // O(regions^2), so past a generous cap (sanitized maps are
    // far smaller) fall back to the largest single region --
    // an understatement, never an overstatement.
    if regions.len() > 4096 {
        return regions
            .iter()
            .filter(|r| r.kind == MemoryKind::Usable)
            .map(|r| r.len)
            .max()
            .unwrap_or(0);
    }
    let usable = |r: &MemoryRegion| r.kind == MemoryKind::Usable && r.len > 0;
    let mut total = 0u64;
    let mut cursor = match regions.iter().filter(|r| usable(r)).map(|r| r.start).min() {
        Some(start) => start,
        None => return 0,
    };
    loop {
        // Next endpoint strictly past the cursor.
        let next = regions
            .iter()
            .filter(|r| usable(r))
            .flat_map(|r| [r.start, r.end()])
            .filter(|&e| e > cursor)
            .min();
        let Some(next) = next else { break };
        if regions
            .iter()
            .filter(|r| usable(r))
            .any(|r| r.start <= cursor && next <= r.end())
        {
            total = total.saturating_add(next - cursor);
        }
        cursor = next;
    }
    total
}

pub fn largest_usable_region(regions: &[MemoryRegion]) -> Option<MemoryRegion> {
    // Rank by the effective span a frame allocator could carve:
    // page-aligned, above the low-memory reserve, and not
    // shadowed by an overlapping non-usable region. Raw `len`
    // let a mostly-reserved or MMIO-shadowed region win.
    // Return the trimmed effective span itself, not the raw
    // region: a caller carving frames from the returned start
    // must not reach below the reserve or into ragged edges
    // the ranking had excluded.
    let effective = |r: &MemoryRegion| -> (u64, u64) {
        if r.kind != MemoryKind::Usable || r.start.checked_add(r.len).is_none() {
            return (0, 0);
        }
        if regions.iter().any(|o| {
            o.kind != MemoryKind::Usable
                && o.len > 0
                && o.start < r.end()
                // A wrapping region covers from its start to
                // the top of the address space; it shadows
                // rather than being ignored as unrepresentable.
                && (o.start.checked_add(o.len).is_none() || r.start < o.end())
        }) {
            return (0, 0);
        }
        let start = align_up(r.start.max(LOW_MEMORY_RESERVE_END), PAGE_SIZE);
        let len = r.end().saturating_sub(start) / PAGE_SIZE * PAGE_SIZE;
        (start, len)
    };
    regions
        .iter()
        .map(|r| {
            let (start, len) = effective(r);
            MemoryRegion {
                start,
                len,
                kind: MemoryKind::Usable,
            }
        })
        .filter(|r| r.len > 0)
        .max_by_key(|r| r.len)
}

/// A bump frame allocator over the usable regions.
///
/// Honest limitations: no freeing, no contiguous multi-frame
/// allocation, no NUMA awareness, no guard against allocating the
/// frame the kernel image itself sits in (the kernel image is in
/// LoaderCode/Data, not Usable, so it is excluded by construction
/// for as long as we never reclaim ReclaimableAfterBoot regions).
/// This is enough for early-boot page tables and stacks; a buddy
/// allocator replaces it before userspace exists.
#[derive(Debug)]
pub struct FrameAllocator<'a> {
    regions: &'a [MemoryRegion],
    region_idx: usize,
    next_frame: u64,
    allocated: u64,
    /// Highest frame end ever handed out. Overlapping usable
    /// regions (unsanitized input) must not hand a frame twice.
    high_water: u64,
}

impl<'a> FrameAllocator<'a> {
    /// `regions` must already be sanitized (sorted, merged).
    /// Unsanitized input that could hand out reserved or
    /// double-allocated frames — unsorted, wrapping, or
    /// different-kind overlaps — fails closed: the allocator
    /// simply has no frames.
    pub fn new(regions: &'a [MemoryRegion]) -> Self {
        let mut a = FrameAllocator {
            regions,
            region_idx: 0,
            next_frame: 0,
            allocated: 0,
            high_water: 0,
        };
        if !Self::map_is_safe(regions) {
            a.region_idx = regions.len();
            return a;
        }
        a.advance_to_usable();
        a
    }

    fn map_is_safe(regions: &[MemoryRegion]) -> bool {
        let mut max_end = [0u64; 6];
        let mut prev_start = 0u64;
        for (i, r) in regions.iter().enumerate() {
            if i > 0 && r.start < prev_start {
                return false; // not sorted by start
            }
            prev_start = r.start;
            if r.len == 0 {
                continue;
            }
            if r.start.checked_add(r.len).is_none() {
                return false;
            }
            for (kind, &end) in max_end.iter().enumerate() {
                if kind != r.kind as usize && end > r.start {
                    return false; // usable overlapping reserved/MMIO
                }
            }
            let slot = &mut max_end[r.kind as usize];
            *slot = (*slot).max(r.end());
        }
        true
    }

    fn advance_to_usable(&mut self) {
        while self.region_idx < self.regions.len() {
            let r = self.regions[self.region_idx];
            if r.kind == MemoryKind::Usable {
                let start = align_up(
                    r.start.max(LOW_MEMORY_RESERVE_END).max(self.high_water),
                    PAGE_SIZE,
                );
                if start
                    .checked_add(PAGE_SIZE)
                    .is_some_and(|end| end <= r.end())
                {
                    self.next_frame = start;
                    return;
                }
            }
            self.region_idx += 1;
        }
        self.next_frame = 0;
    }

    /// Allocate one 4 KiB frame; returns its physical address.
    pub fn allocate_frame(&mut self) -> Option<u64> {
        loop {
            if self.region_idx >= self.regions.len() {
                return None;
            }
            let r = self.regions[self.region_idx];
            if self
                .next_frame
                .checked_add(PAGE_SIZE)
                .is_some_and(|end| end <= r.end())
            {
                let frame = self.next_frame;
                self.next_frame += PAGE_SIZE;
                self.high_water = self.high_water.max(self.next_frame);
                self.allocated = self.allocated.saturating_add(1);
                return Some(frame);
            }
            self.region_idx += 1;
            self.advance_to_usable();
        }
    }

    pub fn allocated_frames(&self) -> u64 {
        self.allocated
    }
}

pub fn align_up(v: u64, align: u64) -> u64 {
    // No debug_assert: a hostile alignment (0, non-power-of-two)
    // must take the guard below in every build profile, not
    // panic in debug and silently pass in release.
    if !align.is_power_of_two() {
        return v;
    }
    // Saturating: aligning an address near u64::MAX must not wrap
    // to a small address a caller would then trust (e.g. picking
    // a frame-allocator span at 0 from a hostile memory map).
    match v.checked_add(align - 1) {
        Some(sum) => sum & !(align - 1),
        None => u64::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }

    #[test]
    fn uefi_type_mapping_fails_closed() {
        assert_eq!(MemoryKind::from_uefi_type(7), MemoryKind::Usable);
        assert_eq!(
            MemoryKind::from_uefi_type(4),
            MemoryKind::ReclaimableAfterBoot
        );
        assert_eq!(MemoryKind::from_uefi_type(9), MemoryKind::AcpiReclaimable);
        assert_eq!(MemoryKind::from_uefi_type(10), MemoryKind::ReservedRuntime);
        assert_eq!(MemoryKind::from_uefi_type(11), MemoryKind::Mmio);
        // Reserved, unusable, and a hypothetical future type:
        assert_eq!(MemoryKind::from_uefi_type(0), MemoryKind::Reserved);
        assert_eq!(MemoryKind::from_uefi_type(8), MemoryKind::Reserved);
        assert_eq!(
            MemoryKind::from_uefi_type(0x8000_0000),
            MemoryKind::Reserved
        );
    }

    #[test]
    fn sanitize_sorts_merges_and_drops_empty() {
        let mut regions = [
            region(0x30_0000, 0x10_0000, MemoryKind::Usable),
            region(0x10_0000, 0x20_0000, MemoryKind::Usable), // adjacent to above
            region(0x0, 0x10_0000, MemoryKind::Reserved),
            region(0x50_0000, 0, MemoryKind::Usable), // dropped
        ];
        let n = sanitize(&mut regions).unwrap();
        assert_eq!(n, 2);
        assert_eq!(regions[0], region(0, 0x10_0000, MemoryKind::Reserved));
        assert_eq!(regions[1], region(0x10_0000, 0x30_0000, MemoryKind::Usable));
        assert_eq!(usable_bytes(&regions[..n]), 0x30_0000);
    }

    #[test]
    fn sanitize_rejects_different_kind_overlap() {
        let mut regions = [
            region(0x10_0000, 0x20_0000, MemoryKind::Usable),
            region(0x20_0000, 0x10_0000, MemoryKind::Mmio),
        ];
        assert!(matches!(
            sanitize(&mut regions),
            Err(SanitizeError::Overlap { .. })
        ));
    }

    #[test]
    fn frame_allocator_skips_low_memory_and_reserved() {
        let mut regions = [
            region(0, 0x20_0000, MemoryKind::Usable), // half below 1MiB reserve
            region(0x20_0000, 0x10_0000, MemoryKind::ReservedRuntime),
            region(0x30_0000, 0x2000, MemoryKind::Usable), // 2 frames
        ];
        let n = sanitize(&mut regions).unwrap();
        let mut alloc = FrameAllocator::new(&regions[..n]);
        // First frame is at the 1 MiB line, not at 0.
        assert_eq!(alloc.allocate_frame(), Some(0x10_0000));
        // Exhaust region 1: (0x20_0000-0x10_0000)/4096 = 256 frames total.
        for _ in 1..256 {
            assert!(alloc.allocate_frame().is_some());
        }
        // Then the small region past the reserved block.
        assert_eq!(alloc.allocate_frame(), Some(0x30_0000));
        assert_eq!(alloc.allocate_frame(), Some(0x30_1000));
        assert_eq!(alloc.allocate_frame(), None);
        assert_eq!(alloc.allocated_frames(), 258);
    }

    #[test]
    fn largest_usable_region_picks_biggest() {
        let regions = [
            region(0x10_0000, 0x10_0000, MemoryKind::Usable),
            region(0x100_0000, 0x400_0000, MemoryKind::Usable),
            region(0x500_0000, 0x800_0000, MemoryKind::Reserved),
        ];
        assert_eq!(largest_usable_region(&regions).unwrap().start, 0x100_0000);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }
    #[test]
    fn align_up_saturates_and_usable_bytes_saturates() {
        assert_eq!(align_up(u64::MAX - 100, PAGE_SIZE), u64::MAX);
        let regions = [
            MemoryRegion {
                start: 0,
                len: u64::MAX,
                kind: MemoryKind::Usable,
            },
            MemoryRegion {
                start: 0,
                len: u64::MAX,
                kind: MemoryKind::Usable,
            },
        ];
        assert_eq!(usable_bytes(&regions), u64::MAX);
    }
    #[test]
    fn frame_allocator_top_of_address_space() {
        let regions = [MemoryRegion {
            start: u64::MAX - 8191,
            len: 8191,
            kind: MemoryKind::Usable,
        }];
        let mut a = FrameAllocator::new(&regions);
        // Only one whole frame fits below the wrap point; no panic.
        assert_eq!(a.allocate_frame(), Some(u64::MAX - 8191 + 4095 & !4095));
        assert_eq!(a.allocate_frame(), None);
    }
    #[test]
    fn sanitize_overlap_error_leaves_entries_intact() {
        // Same-kind overlap would merge, then a different-kind
        // overlap errors: original entries must survive for retry.
        let mut regions = [
            region(0x30_0000, 0x10_0000, MemoryKind::Mmio),
            region(0x10_0000, 0x20_0000, MemoryKind::Usable),
            region(0x18_0000, 0x20_0000, MemoryKind::Usable),
        ];
        let before = regions;
        assert!(sanitize(&mut regions).is_err());
        let mut sorted_before = before;
        sorted_before.sort_unstable_by_key(|r| (r.start, r.kind));
        assert_eq!(regions, sorted_before);
    }
    #[test]
    fn frame_allocator_refuses_unsafe_maps_and_never_double_allocates() {
        // Usable overlapping MMIO: fail closed.
        let regions = [
            region(0x10_0000, 0x20_0000, MemoryKind::Usable),
            region(0x18_0000, 0x10_0000, MemoryKind::Mmio),
        ];
        assert_eq!(FrameAllocator::new(&regions).allocate_frame(), None);
        // Unsorted: fail closed.
        let regions = [
            region(0x30_0000, 0x10_0000, MemoryKind::Usable),
            region(0x10_0000, 0x10_0000, MemoryKind::Usable),
        ];
        assert_eq!(FrameAllocator::new(&regions).allocate_frame(), None);
        // Overlapping usable regions: frames handed out once.
        let regions = [
            region(0x10_0000, 0x2000, MemoryKind::Usable),
            region(0x10_1000, 0x2000, MemoryKind::Usable),
        ];
        let mut a = FrameAllocator::new(&regions);
        assert_eq!(a.allocate_frame(), Some(0x10_0000));
        assert_eq!(a.allocate_frame(), Some(0x10_1000));
        assert_eq!(a.allocate_frame(), Some(0x10_2000));
        assert_eq!(a.allocate_frame(), None);
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    fn desc(ty: u32, phys: u64, pages: u64) -> [u8; 40] {
        let mut d = [0u8; 40];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d
    }
    #[test]
    fn decode_descriptors_truncation_and_overflow_fail_closed() {
        let mut bytes = [0u8; 120];
        bytes[0..40].copy_from_slice(&desc(7, 0x10_0000, 16));
        bytes[40..80].copy_from_slice(&desc(0, 0x20_0000, 16));
        bytes[80..120].copy_from_slice(&desc(7, 0x30_0000, 16));
        let sentinel = MemoryRegion {
            start: 0xAA,
            len: 0xBB,
            kind: MemoryKind::Mmio,
        };
        // More descriptors than output slots: error, out untouched
        // (truncating would drop the reserved region and let the
        // frame allocator hand out its frames).
        let mut out = [sentinel; 2];
        assert!(decode_uefi_memory_map(&bytes, 40, &mut out).is_err());
        assert_eq!(out, [sentinel; 2]);
        // Partial trailing descriptor.
        let mut out = [sentinel; 4];
        assert!(decode_uefi_memory_map(&bytes[..100], 40, &mut out).is_err());
        assert_eq!(out, [sentinel; 4]);
        // Page count wrapping len.
        let mut bad = [0u8; 40];
        bad.copy_from_slice(&desc(7, 0x10_0000, u64::MAX / 4096 + 1));
        assert!(decode_uefi_memory_map(&bad, 40, &mut out).is_err());
        assert_eq!(out, [sentinel; 4]);
        // Happy path.
        let n = decode_uefi_memory_map(&bytes, 40, &mut out).unwrap();
        assert_eq!(n, 3);
        assert_eq!(out[1].kind, MemoryKind::Reserved);
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    extern crate std;
    use super::*;

    #[test]
    fn align_up_hostile_alignment_never_panics() {
        // The release guard returned `v`, but a debug_assert!
        // panicked first in debug builds on align 0 / non-power
        // of two — exactly the hostile value the guard exists for.
        assert_eq!(align_up(0x1234, 0), 0x1234);
        assert_eq!(align_up(0x1234, 3), 0x1234);
        assert_eq!(align_up(0x1234, 6), 0x1234);
        assert_eq!(align_up(u64::MAX, 0), u64::MAX);
        assert_eq!(align_up(0x1234, 1), 0x1234);
        assert_eq!(align_up(0x1234, PAGE_SIZE), 0x2000);
    }

    #[test]
    fn seeded_sanitize_and_allocator_invariants() {
        // Random region soup: sanitize either errors (overlap /
        // overflow) or yields sorted, non-overlapping output, and
        // the frame allocator over it never repeats a frame and
        // never hands out low memory or a non-usable frame.
        let mut state = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let kinds = [
            MemoryKind::Usable,
            MemoryKind::Reserved,
            MemoryKind::Mmio,
            MemoryKind::ReservedRuntime,
            MemoryKind::ReclaimableAfterBoot,
            MemoryKind::AcpiReclaimable,
        ];
        for _ in 0..600 {
            let mut regions = [MemoryRegion {
                start: 0,
                len: 0,
                kind: MemoryKind::Reserved,
            }; 8];
            for r in regions.iter_mut() {
                // Page-ish starts/lengths in a small window so
                // overlaps and adjacencies actually occur; the
                // odd huge length exercises the overflow path.
                r.start = (next() % 32) * PAGE_SIZE;
                r.len = if next() % 16 == 0 {
                    u64::MAX - (next() % 8192)
                } else {
                    (next() % 8) * PAGE_SIZE
                };
                r.kind = kinds[(next() % 6) as usize];
            }
            let snapshot = regions;
            match sanitize(&mut regions) {
                Ok(n) => {
                    let live = &regions[..n];
                    for w in live.windows(2) {
                        assert!(w[0].start < w[1].start || w[0].end() <= w[1].start);
                        assert!(w[0].end() <= w[1].start, "overlap in {live:?}");
                    }
                    for r in live {
                        assert!(r.len > 0);
                        assert!(r.start.checked_add(r.len).is_some());
                    }
                    let mut alloc = FrameAllocator::new(live);
                    let mut seen: std::vec::Vec<u64> = std::vec::Vec::new();
                    while let Some(frame) = alloc.allocate_frame() {
                        assert!(frame >= LOW_MEMORY_RESERVE_END);
                        assert_eq!(frame % PAGE_SIZE, 0);
                        assert!(!seen.contains(&frame), "double alloc {frame:#x}");
                        assert!(live.iter().any(|r| {
                            r.kind == MemoryKind::Usable
                                && frame >= r.start
                                && frame + PAGE_SIZE <= r.end()
                        }));
                        seen.push(frame);
                        assert!(seen.len() <= 512);
                    }
                    assert_eq!(alloc.allocated_frames(), seen.len() as u64);
                }
                Err(_) => {
                    // Error leaves every original entry present
                    // (sorted), per the retry contract.
                    let mut a: std::vec::Vec<_> =
                        snapshot.iter().map(|r| (r.start, r.len)).collect();
                    let mut b: std::vec::Vec<_> =
                        regions.iter().map(|r| (r.start, r.len)).collect();
                    a.sort();
                    b.sort();
                    assert_eq!(a, b);
                }
            }
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;
    fn desc(ty: u32, phys: u64, virt: u64, pages: u64, attr: u64) -> [u8; 40] {
        let mut d = [0u8; 40];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
        d[16..24].copy_from_slice(&virt.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        d
    }
    #[test]
    fn proof9_decode_rejects_forged_descriptor_fields() {
        let sentinel = MemoryRegion {
            start: 0xAA,
            len: 0xBB,
            kind: MemoryKind::Mmio,
        };
        for (name, bytes, size) in [
            (
                "unaligned phys",
                std::vec::Vec::from(desc(7, 0x10_0800, 0, 16, 0)),
                40usize,
            ),
            (
                "virtual start set",
                std::vec::Vec::from(desc(7, 0x10_0000, 0xFFFF_8000_0000_0000, 16, 0)),
                40,
            ),
            (
                "unknown attribute bit",
                std::vec::Vec::from(desc(7, 0x10_0000, 0, 16, 1 << 20)),
                40,
            ),
            (
                "zero pages usable",
                std::vec::Vec::from(desc(7, 0x10_0000, 0, 0, 0)),
                40,
            ),
            ("empty map", Vec::new(), 40),
        ] {
            let mut out = [sentinel; 2];
            assert!(
                decode_uefi_memory_map(&bytes, size, &mut out).is_err(),
                "{name}"
            );
            assert_eq!(out, [sentinel; 2], "{name}: out touched");
        }
        // 41-byte descriptor stride.
        let mut bytes = std::vec![0u8; 41];
        bytes[..40].copy_from_slice(&desc(7, 0x10_0000, 0, 16, 0));
        let mut out = [sentinel; 2];
        assert!(decode_uefi_memory_map(&bytes, 41, &mut out).is_err());
        // Known attributes (WB | runtime) still decode, runtime
        // still wins over the type.
        let bytes = desc(7, 0x10_0000, 0, 16, 0x8 | (1u64 << 63));
        let n = decode_uefi_memory_map(&bytes, 40, &mut out).unwrap();
        assert_eq!(out[..n][0].kind, MemoryKind::ReservedRuntime);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_descriptor_padding_must_be_zero() {
        // EFI_MEMORY_DESCRIPTOR bytes 4..8 are reserved padding.
        // Every other forged field is refused; a nonzero padding
        // dword is the same class of corrupt/forged descriptor
        // and must not decode as usable RAM.
        let mut d = [0u8; 40];
        d[0..4].copy_from_slice(&7u32.to_le_bytes());
        d[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        d[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
        d[24..32].copy_from_slice(&16u64.to_le_bytes());
        let sentinel = MemoryRegion {
            start: 0xAA,
            len: 0xBB,
            kind: MemoryKind::Mmio,
        };
        let mut out = [sentinel; 2];
        assert_eq!(
            decode_uefi_memory_map(&d, 40, &mut out),
            Err(MemmapDecodeError::BadDescriptor)
        );
        assert_eq!(out, [sentinel; 2], "out touched on error");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;

    fn desc_attr(attr: u64) -> [u8; 40] {
        let mut d = [0u8; 40];
        d[0..4].copy_from_slice(&7u32.to_le_bytes()); // Conventional
        d[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
        d[24..32].copy_from_slice(&16u64.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        d
    }

    #[test]
    fn proof23_conventional_with_conflicting_attributes_is_not_usable() {
        // Seeded: only the runtime attribute bit was honored;
        // conventional memory marked specific-purpose (SP),
        // read-only (RO), non-volatile (NV), CPU-crypto, or
        // cacheable-but-not-write-back decoded as plain Usable
        // RAM the frame allocator would hand out.
        let mut out = [MemoryRegion {
            start: 0,
            len: 0,
            kind: MemoryKind::Reserved,
        }; 1];
        for (tag, attr) in [
            ("SP", 0x8 | (1 << 18)),
            ("RO", 0x8 | (1 << 17)),
            ("NV", 0x8 | (1 << 15)),
            ("CPU_CRYPTO", 0x8 | (1 << 19)),
            ("UC-only", 0x1),
            ("WC-only", 0x2),
        ] {
            let bytes = desc_attr(attr);
            assert_eq!(decode_uefi_memory_map(&bytes, 40, &mut out), Ok(1), "{tag}");
            assert_eq!(out[0].kind, MemoryKind::Reserved, "{tag} attr {attr:#x}");
        }
        // Plain WB conventional (and unspecified attr 0) stays
        // usable; runtime still wins as ReservedRuntime.
        for attr in [0x8, 0xF, 0] {
            let bytes = desc_attr(attr);
            assert_eq!(decode_uefi_memory_map(&bytes, 40, &mut out), Ok(1));
            assert_eq!(out[0].kind, MemoryKind::Usable, "attr {attr:#x}");
        }
        let bytes = desc_attr(0x8 | (1u64 << 63));
        assert_eq!(decode_uefi_memory_map(&bytes, 40, &mut out), Ok(1));
        assert_eq!(out[0].kind, MemoryKind::ReservedRuntime);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }
    #[test]
    fn proof30_largest_usable_is_effective_and_unshadowed() {
        // Seeded: largest_usable_region picked by raw len, so a
        // huge region mostly below the 1 MiB reserve (or shadowed
        // by an overlapping reserved/MMIO region) beat a smaller
        // fully usable region a span could actually be carved from.
        let regions = [
            region(0, 0x20_0000, MemoryKind::Usable), // only 1 MiB above reserve
            region(0x40_0000, 0x18_0000, MemoryKind::Usable), // 1.5 MiB effective
        ];
        assert_eq!(largest_usable_region(&regions).unwrap().start, 0x40_0000);
        let shadowed = [
            region(0x10_0000, 0x40_0000, MemoryKind::Usable),
            region(0x20_0000, 0x10_0000, MemoryKind::Mmio),
            region(0x80_0000, 0x20_0000, MemoryKind::Usable),
        ];
        assert_eq!(largest_usable_region(&shadowed).unwrap().start, 0x80_0000);
        // Unaligned start: effective span starts at next page.
        let unaligned = [
            region(0x10_0800, 0x10_0000, MemoryKind::Usable),
            region(0x40_0000, 0x10_0000, MemoryKind::Usable),
        ];
        assert_eq!(largest_usable_region(&unaligned).unwrap().start, 0x40_0000);
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }
    #[test]
    fn proof34_largest_usable_returns_trimmed_span() {
        // Ranking used the effective span, but the returned
        // region was the raw one: start below the 1 MiB
        // reserve / unaligned, ragged end. A caller carving
        // frames from the returned start would hand out low
        // or unaligned frames the ranking had excluded.
        let regions = [region(0x8000, 0x20_0000, MemoryKind::Usable)];
        let got = largest_usable_region(&regions).unwrap();
        assert_eq!(got.start, LOW_MEMORY_RESERVE_END);
        assert_eq!(got.len, 0x20_8000 - LOW_MEMORY_RESERVE_END);
        let regions = [region(0x10_0800, 0x10_0800, MemoryKind::Usable)];
        let got = largest_usable_region(&regions).unwrap();
        assert_eq!(got.start, 0x10_1000);
        assert_eq!(got.start % PAGE_SIZE, 0);
        assert_eq!(got.len % PAGE_SIZE, 0);
        assert!(got.end() <= 0x10_0800 + 0x10_0800);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }
    #[test]
    fn proof89_conventional_write_read_protected_not_usable() {
        // EFI_MEMORY_WP (bit 12) / RP (bit 13) conventional
        // memory is write-/read-protected: handing its frames
        // to the allocator as plain RAM faults on first use.
        for attr in [1u64 << 12, 1 << 13] {
            let mut d = [0u8; 40];
            d[0..4].copy_from_slice(&7u32.to_le_bytes());
            d[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
            d[24..32].copy_from_slice(&16u64.to_le_bytes());
            d[32..40].copy_from_slice(&attr.to_le_bytes());
            let mut out = [region(0, 0, MemoryKind::Reserved); 1];
            assert_eq!(decode_uefi_memory_map(&d, 40, &mut out), Ok(1));
            assert_ne!(out[0].kind, MemoryKind::Usable, "attr {attr:#x}");
        }
    }
    #[test]
    fn proof89_largest_usable_wrapping_reserved_shadow_refused() {
        // A reserved region whose start+len wraps covers
        // everything from its start up; it must shadow the
        // usable region it overlaps, not be ignored as
        // unrepresentable.
        let regions = [
            region(0x10_0000, 0x10_0000, MemoryKind::Usable),
            region(0x18_0000, u64::MAX - 0x10_0000, MemoryKind::Reserved),
        ];
        assert_eq!(largest_usable_region(&regions), None);
    }
    #[test]
    fn proof89_usable_bytes_counts_overlaps_once() {
        // Unsanitized overlapping usable regions must not
        // double-count RAM in the boot accounting.
        let regions = [
            region(0, 100, MemoryKind::Usable),
            region(50, 100, MemoryKind::Usable),
            region(60, 10, MemoryKind::Usable),
            region(1000, 100, MemoryKind::Usable),
            region(0, 5000, MemoryKind::Reserved),
        ];
        assert_eq!(usable_bytes(&regions), 250);
    }
}
