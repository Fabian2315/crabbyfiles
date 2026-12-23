//! 4-level x86-64 page-table construction (pure logic).
//!
//! The builder never dereferences a physical address itself: the
//! caller supplies a [`TableStore`] that allocates zeroed table
//! frames and hands back `&mut [u64; 512]` views of them. On real
//! hardware that store is the frame allocator plus identity-mapped
//! casts (in the boot crate); in host tests it is a fixed array of
//! fake frames. Same builder, both worlds — that is the point.
//!
//! Mapping strategy for this rung, deliberately simple and stated
//! plainly: identity-map physical memory (and the MMIO window below
//! 4 GiB) with 2 MiB huge pages, RW, supervisor-only. That is *not*
//! W^X and not a kernel/user split; it is the minimum that lets us
//! own CR3 without breaking the framebuffer/serial/APIC addresses
//! the rest of early boot already uses. On top of the identity map
//! we map the kernel/IST stacks at high canonical addresses with
//! 4 KiB pages and an unmapped guard page below each stack, which
//! is where paging starts earning its keep. Splitting a huge page
//! into 4 KiB pages (for uncacheable APIC/IOAPIC mappings) is
//! supported by [`map_page_4k`].

pub const PAGE_SIZE: u64 = 4096;
pub const HUGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
pub const GIB: u64 = 1024 * 1024 * 1024;

pub mod flags {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const CACHE_DISABLE: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    pub const HUGE: u64 = 1 << 7;
    pub const GLOBAL: u64 = 1 << 8;
    pub const NO_EXECUTE: u64 = 1 << 63;
    /// Uncacheable MMIO: PCD + PWT selects UC in the default PAT.
    pub const MMIO_UC: u64 = PRESENT | WRITABLE | CACHE_DISABLE | WRITE_THROUGH;
}

/// Physical-address field of a page-table entry (bits 12..=51).
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

pub fn entry_addr(entry: u64) -> u64 {
    entry & ADDR_MASK
}

pub fn is_present(entry: u64) -> bool {
    entry & flags::PRESENT != 0
}

/// (PML4, PDPT, PD, PT) indices for a virtual address.
pub fn indices(va: u64) -> (usize, usize, usize, usize) {
    (
        ((va >> 39) & 0x1FF) as usize,
        ((va >> 30) & 0x1FF) as usize,
        ((va >> 21) & 0x1FF) as usize,
        ((va >> 12) & 0x1FF) as usize,
    )
}

pub fn is_canonical(va: u64) -> bool {
    let sign = (va >> 47) & 1;
    let upper = va >> 48;
    if sign == 0 {
        upper == 0
    } else {
        upper == 0xFFFF
    }
}

/// Where page-table frames come from and how to view them. Frames
/// are identified by physical address; `alloc_table` must return a
/// zeroed, 4 KiB-aligned frame.
pub trait TableStore {
    fn alloc_table(&mut self) -> Option<u64>;
    fn table_mut(&mut self, phys: u64) -> &mut [u64; 512];
    fn table(&self, phys: u64) -> &[u64; 512];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    OutOfFrames,
    NonCanonical(u64),
    Misaligned(u64),
    /// Identity request beyond what PML4[0] covers (512 GiB).
    TooLarge(u64),
    /// A 1 GiB huge page already covers this address; we never
    /// create those, so seeing one means a bug elsewhere.
    HugePageInTheWay(u64),
    /// Leaf flags outside the encodable set (address bits in a
    /// flags word would silently retarget the mapping).
    InvalidFlags(u64),
    /// Table store handed back a frame already in use as a table:
    /// linking it would alias two levels into one frame.
    DuplicateFrame(u64),
    /// A present 4 KiB leaf already maps this va to a different
    /// frame or with different flags: silently retargeting it
    /// would alias whatever the old frame held. Unmap first.
    AlreadyMapped(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityStats {
    pub root_phys: u64,
    pub gib_mapped: u64,
    pub tables_used: u64,
}

/// How many GiB of identity map to build: at least 4 (covers the
/// LAPIC/IOAPIC MMIO window and typical framebuffers), enough for
/// `max_addr_exclusive` (RAM end, framebuffer end), rounded up.
pub fn identity_gib_needed(max_addr_exclusive: u64) -> Result<u64, PagingError> {
    let gib = max_addr_exclusive.div_ceil(GIB).max(4);
    if gib > 512 {
        return Err(PagingError::TooLarge(max_addr_exclusive));
    }
    Ok(gib)
}

/// Build an identity map of `gib` GiB starting at physical 0 using
/// 2 MiB huge pages, present + writable + supervisor. Returns the
/// PML4 frame to load into CR3.
pub fn build_identity<S: TableStore>(
    store: &mut S,
    gib: u64,
) -> Result<IdentityStats, PagingError> {
    if gib == 0 || gib > 512 {
        return Err(PagingError::TooLarge(gib.saturating_mul(GIB)));
    }
    // Preallocate every table before linking any: running out of
    // frames halfway used to leave a half-built identity map
    // linked from the root. (Allocated frames themselves cannot
    // be returned to the store — it has no free — but no table
    // contents are mutated on failure.)
    let needed = gib as usize + 2;
    let mut frames = [0u64; 514];
    for i in 0..needed {
        let f = store.alloc_table().ok_or(PagingError::OutOfFrames)?;
        if f & !ADDR_MASK != 0 {
            return Err(PagingError::Misaligned(f));
        }
        if frames[..i].contains(&f) {
            return Err(PagingError::DuplicateFrame(f));
        }
        frames[i] = f;
    }
    // Zero every allocated table: a recycled dirty frame must
    // not leave stale present entries beyond what we link.
    for &f in &frames[..needed] {
        store.table_mut(f).fill(0);
    }
    let (root, pdpt) = (frames[0], frames[1]);
    store.table_mut(root)[0] = pdpt | flags::PRESENT | flags::WRITABLE;
    for i in 0..gib {
        let pd = frames[2 + i as usize];
        store.table_mut(pdpt)[i as usize] = pd | flags::PRESENT | flags::WRITABLE;
        let pd_table = store.table_mut(pd);
        for j in 0..512u64 {
            let phys = i * GIB + j * HUGE_PAGE_SIZE;
            pd_table[j as usize] = phys | flags::PRESENT | flags::WRITABLE | flags::HUGE;
        }
    }
    Ok(IdentityStats {
        root_phys: root,
        gib_mapped: gib,
        tables_used: needed as u64,
    })
}

/// Map one 4 KiB page `va -> pa` with `leaf_flags` (PRESENT is added
/// if missing), allocating intermediate tables as needed. If a 2 MiB
/// huge page covers `va`, it is first split into 512 identity 4 KiB
/// pages with the huge page's flags, then the target entry is
/// replaced — this is how the APIC/IOAPIC pages become uncacheable
/// inside an otherwise cacheable identity map.
pub fn map_page_4k<S: TableStore>(
    store: &mut S,
    root_phys: u64,
    va: u64,
    pa: u64,
    leaf_flags: u64,
) -> Result<(), PagingError> {
    if !is_canonical(va) {
        return Err(PagingError::NonCanonical(va));
    }
    if !va.is_multiple_of(PAGE_SIZE) || !pa.is_multiple_of(PAGE_SIZE) {
        return Err(PagingError::Misaligned(va | pa));
    }
    // pa must fit the entry address field; bits above it would
    // silently become flag/reserved bits in the leaf.
    if pa & !ADDR_MASK != 0 || root_phys & !ADDR_MASK != 0 {
        return Err(PagingError::Misaligned(pa | root_phys));
    }
    // Leaf flags must be flags: address/reserved bits ORed into
    // the leaf would silently retarget or corrupt the mapping.
    const LEAF_ALLOWED: u64 = flags::PRESENT
        | flags::WRITABLE
        | flags::USER
        | flags::WRITE_THROUGH
        | flags::CACHE_DISABLE
        | flags::ACCESSED
        | flags::DIRTY
        | flags::GLOBAL
        | flags::NO_EXECUTE;
    if leaf_flags & !LEAF_ALLOWED != 0 {
        return Err(PagingError::InvalidFlags(leaf_flags));
    }
    // A GLOBAL user page survives address-space switches in
    // the TLB: never a legitimate leaf combination.
    if leaf_flags & flags::USER != 0 && leaf_flags & flags::GLOBAL != 0 {
        return Err(PagingError::InvalidFlags(leaf_flags));
    }
    // A USER leaf in the kernel half would make kernel-half
    // addresses ring-3 accessible (and upgrade the shared
    // kernel-half intermediates to USER): user mappings belong
    // in the user half only, mirroring user_accessible.
    if leaf_flags & flags::USER != 0 && va >> 47 != 0 {
        return Err(PagingError::InvalidFlags(leaf_flags));
    }
    // A USER leaf naming a frame below the 1 MiB low-memory
    // reserve hands ring 3 the IVT/BDA/legacy area (the same
    // reserve the frame allocators never hand out).
    if leaf_flags & flags::USER != 0 && pa < 0x10_0000 {
        return Err(PagingError::InvalidFlags(leaf_flags));
    }
    let (i4, i3, i2, i1) = indices(va);
    // Existing path entries must be encodable: reserved bits or
    // NX on an intermediate would fault/block the leaf we are
    // about to link, and upgrading flags in place would preserve
    // the corruption. Reject before any mutation.
    // USER propagates to intermediates: the CPU ANDs U/S across
    // levels, so a user leaf under supervisor intermediates is
    // unreachable from ring 3. Granting USER on the path alone
    // exposes nothing — every leaf still decides.
    const PATH_ALLOWED: u64 = ADDR_MASK
        | flags::PRESENT
        | flags::WRITABLE
        | flags::USER
        | flags::WRITE_THROUGH
        | flags::CACHE_DISABLE
        | flags::ACCESSED
        | flags::HUGE
        | flags::NO_EXECUTE
        | 0xE00; // available-to-software bits 9..=11
    let intermediate = flags::PRESENT | flags::WRITABLE | (leaf_flags & flags::USER);

    // Walk first, allocate every needed table, then link: a
    // failure partway must not leave intermediate tables linked
    // or USER bits upgraded for a mapping that never happened.
    let e4 = store.table(root_phys)[i4];
    if is_present(e4) && e4 & !PATH_ALLOWED != 0 {
        return Err(PagingError::InvalidFlags(e4));
    }
    let e3 = if is_present(e4) {
        if e4 & flags::HUGE != 0 {
            return Err(PagingError::HugePageInTheWay(e4));
        }
        store.table(entry_addr(e4))[i3]
    } else {
        0
    };
    if is_present(e3) && e3 & !PATH_ALLOWED != 0 {
        return Err(PagingError::InvalidFlags(e3));
    }
    let e2 = if is_present(e3) {
        if e3 & flags::HUGE != 0 {
            return Err(PagingError::HugePageInTheWay(e3));
        }
        store.table(entry_addr(e3))[i2]
    } else {
        0
    };
    if is_present(e2) {
        // A huge leaf's flags become every split leaf's flags;
        // reserved/NX bits there are as invalid as in the path.
        // (DIRTY is legitimate on a huge leaf.)
        if e2 & !(PATH_ALLOWED | flags::DIRTY | flags::GLOBAL | (1 << 12)) != 0 {
            return Err(PagingError::InvalidFlags(e2));
        }
        if e2 & flags::HUGE == 0 && e2 & (flags::DIRTY | flags::GLOBAL | (1 << 12)) != 0 {
            return Err(PagingError::InvalidFlags(e2));
        }
        if e2 & flags::HUGE != 0 && entry_addr(e2) & (HUGE_PAGE_SIZE - 1) != 0 {
            return Err(PagingError::InvalidFlags(e2));
        }
        // Splitting a USER|GLOBAL huge leaf would propagate
        // the combination map_page_4k refuses to create into
        // 512 placeholder leaves.
        if e2 & flags::HUGE != 0 && e2 & flags::USER != 0 && e2 & flags::GLOBAL != 0 {
            return Err(PagingError::InvalidFlags(e2));
        }
    }
    // XD on any intermediate blocks execution below it and cannot
    // be cleared by the flag upgrade (that would widen access):
    // an executable leaf under it would be silently unreachable.
    if leaf_flags & flags::NO_EXECUTE == 0
        && ([e4, e3]
            .iter()
            .any(|e| is_present(*e) && e & flags::NO_EXECUTE != 0)
            || (is_present(e2) && e2 & flags::HUGE == 0 && e2 & flags::NO_EXECUTE != 0))
    {
        return Err(PagingError::InvalidFlags(leaf_flags));
    }
    // A present PT leaf may only be remapped identically
    // (the LAPIC page is named by both MADT and the MSR base),
    // unless it is a split placeholder (available bit 9, set
    // only by the huge-page split below; explicit leaf flags
    // cannot carry it): a different frame or wider flags over
    // an explicit mapping is a silent alias.
    if is_present(e2) && e2 & flags::HUGE == 0 {
        let e1 = store.table(entry_addr(e2))[i1];
        // ACCESSED/DIRTY are CPU-set on a live leaf: an
        // identical remap must not compare unequal over them.
        const AD: u64 = flags::ACCESSED | flags::DIRTY;
        if is_present(e1)
            && e1 & (1 << 9) == 0
            && (entry_addr(e1) != pa
                || e1 & !ADDR_MASK & !AD != (leaf_flags | flags::PRESENT) & !AD)
        {
            return Err(PagingError::AlreadyMapped(e1));
        }
    }
    let needed = if !is_present(e4) {
        3
    } else if !is_present(e3) {
        2
    } else if !is_present(e2) || e2 & flags::HUGE != 0 {
        1
    } else {
        0
    };
    let mut prealloc = [0u64; 3];
    // Frames already in use on this path: a fresh table aliasing
    // one would corrupt the walk it is being linked into.
    let in_use = [
        Some(root_phys),
        is_present(e4).then(|| entry_addr(e4)),
        is_present(e3).then(|| entry_addr(e3)),
        (is_present(e2) && e2 & flags::HUGE == 0).then(|| entry_addr(e2)),
    ];
    // A user leaf naming a page-table frame on this path hands
    // ring 3 its own page tables. (Supervisor leaves naming
    // tables are the identity/direct-map design; table frames
    // off this path cannot be known from the store trait.)
    if leaf_flags & flags::USER != 0 && in_use.iter().flatten().any(|&u| u == pa) {
        return Err(PagingError::DuplicateFrame(pa));
    }
    // A user leaf naming a page-table frame on this path (or
    // one about to be linked into it) hands ring 3 its own
    // page tables. Supervisor leaves are a separate design
    // (the identity map already covers table frames); a USER
    // alias of a known table frame is never legitimate.
    if leaf_flags & flags::USER != 0 && in_use.iter().flatten().any(|&u| u == pa) {
        return Err(PagingError::DuplicateFrame(pa));
    }
    for i in 0..needed {
        let f = store.alloc_table().ok_or(PagingError::OutOfFrames)?;
        if f & !ADDR_MASK != 0 {
            return Err(PagingError::Misaligned(f));
        }
        if prealloc[..i].contains(&f) || in_use.iter().flatten().any(|&u| u == f) {
            return Err(PagingError::DuplicateFrame(f));
        }
        // Same rule for a table frame allocated by this call:
        // the user leaf must not name the PT being linked.
        if leaf_flags & flags::USER != 0 && f == pa {
            return Err(PagingError::DuplicateFrame(pa));
        }
        if leaf_flags & flags::USER != 0 && f == pa {
            return Err(PagingError::DuplicateFrame(pa));
        }
        prealloc[i] = f;
    }
    for &f in &prealloc[..needed] {
        store.table_mut(f).fill(0);
    }
    let mut next = 0usize;
    let mut take = || {
        let f = prealloc[next];
        next += 1;
        f
    };

    let pdpt = if is_present(e4) {
        if e4 & intermediate != intermediate {
            store.table_mut(root_phys)[i4] = e4 | intermediate;
        }
        entry_addr(e4)
    } else {
        let child = take();
        store.table_mut(root_phys)[i4] = child | intermediate;
        child
    };
    let pd = if is_present(e3) {
        if e3 & intermediate != intermediate {
            store.table_mut(pdpt)[i3] = e3 | intermediate;
        }
        entry_addr(e3)
    } else {
        let child = take();
        store.table_mut(pdpt)[i3] = child | intermediate;
        child
    };
    // PD entry: absent, huge (split), or existing PT.
    let pt = if !is_present(e2) {
        let pt = take();
        store.table_mut(pd)[i2] = pt | intermediate;
        pt
    } else if e2 & flags::HUGE != 0 {
        let pt = take();
        let base = entry_addr(e2) & !(HUGE_PAGE_SIZE - 1);
        // Mark split placeholders with available bit 9 so a
        // later explicit map may replace them (see above).
        let split_flags = (e2 & !ADDR_MASK & !flags::HUGE) | (1 << 9);
        {
            let table = store.table_mut(pt);
            for j in 0..512u64 {
                table[j as usize] = (base + j * PAGE_SIZE) | split_flags;
            }
        }
        store.table_mut(pd)[i2] = pt | intermediate;
        pt
    } else {
        if e2 & intermediate != intermediate {
            store.table_mut(pd)[i2] = e2 | intermediate;
        }
        entry_addr(e2)
    };
    store.table_mut(pt)[i1] = pa | leaf_flags | flags::PRESENT;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub phys: u64,
    pub flags: u64,
    pub page_size: u64,
}

/// Per-level entry validity: available bits 9..=11 are legal at
/// every level; DIRTY/GLOBAL/PAT(bit12) only on leaves; HUGE
/// only as a PDPT/PD leaf. A forged entry with reserved bits
/// faults on the CPU, so the software walk must not vouch for it.
fn entry_valid(entry: u64, level: u8) -> bool {
    // level: 4=PML4, 3=PDPT, 2=PD, 1=PT leaf
    let mut allowed = ADDR_MASK
        | flags::PRESENT
        | flags::WRITABLE
        | flags::USER
        | flags::WRITE_THROUGH
        | flags::CACHE_DISABLE
        | flags::ACCESSED
        | flags::NO_EXECUTE
        | 0xE00;
    let huge = entry & flags::HUGE != 0;
    if level == 1 || (huge && (level == 3 || level == 2)) {
        allowed |= flags::DIRTY | flags::GLOBAL | (1 << 12);
    }
    if level == 3 || level == 2 {
        allowed |= flags::HUGE;
    }
    if !is_present(entry) || entry & !allowed != 0 {
        return false;
    }
    // A GLOBAL user leaf survives address-space switches in
    // the TLB: map_page_4k refuses to create one, and the
    // software walk must not vouch for a forged one either.
    if (level == 1 || (huge && (level == 3 || level == 2)))
        && entry & flags::USER != 0
        && entry & flags::GLOBAL != 0
    {
        return false;
    }
    // Huge-page phys must be naturally aligned: the low address
    // bits are reserved and fault on the CPU, so truncating
    // them in translate/split would vouch for a mapping that
    // does not exist.
    if huge && level == 3 && entry_addr(entry) & (GIB - 1) != 0 {
        return false;
    }
    if huge && level == 2 && entry_addr(entry) & (HUGE_PAGE_SIZE - 1) != 0 {
        return false;
    }
    true
}

/// Software page walk, for verification and debugging. Returns
/// `None` for an unmapped address (e.g. a stack guard page).
pub fn translate<S: TableStore>(store: &S, root_phys: u64, va: u64) -> Option<Translation> {
    if !is_canonical(va) || root_phys & !ADDR_MASK != 0 {
        return None; // non-canonical aliases share indices; not a mapping
    }
    let (i4, i3, i2, i1) = indices(va);
    let e4 = store.table(root_phys)[i4];
    if !entry_valid(e4, 4) {
        return None;
    }
    // Effective flags: the CPU ANDs USER/WRITABLE across
    // levels and XD at any level blocks execution, so the
    // leaf's raw bits alone would overstate access.
    let effective = |leaf: u64, path: &[u64]| {
        let mut f = leaf & !ADDR_MASK;
        if path.iter().any(|e| e & flags::USER == 0) {
            f &= !flags::USER;
        }
        if path.iter().any(|e| e & flags::WRITABLE == 0) {
            f &= !flags::WRITABLE;
        }
        if path.iter().any(|e| e & flags::NO_EXECUTE != 0) {
            f |= flags::NO_EXECUTE;
        }
        f
    };
    let e3 = store.table(entry_addr(e4))[i3];
    if !entry_valid(e3, 3) {
        return None;
    }
    if e3 & flags::HUGE != 0 {
        let base = entry_addr(e3) & !(GIB - 1);
        return Some(Translation {
            phys: base + (va & (GIB - 1)),
            flags: effective(e3, &[e4]),
            page_size: GIB,
        });
    }
    let e2 = store.table(entry_addr(e3))[i2];
    if !entry_valid(e2, 2) {
        return None;
    }
    if e2 & flags::HUGE != 0 {
        let base = entry_addr(e2) & !(HUGE_PAGE_SIZE - 1);
        return Some(Translation {
            phys: base + (va & (HUGE_PAGE_SIZE - 1)),
            flags: effective(e2, &[e4, e3]),
            page_size: HUGE_PAGE_SIZE,
        });
    }
    let e1 = store.table(entry_addr(e2))[i1];
    if !entry_valid(e1, 1) {
        return None;
    }
    Some(Translation {
        phys: entry_addr(e1) + (va & (PAGE_SIZE - 1)),
        flags: effective(e1, &[e4, e3, e2]),
        page_size: PAGE_SIZE,
    })
}

/// May ring 3 access `va` with this intent? Walks every level:
/// USER must be set on intermediates *and* the leaf, WRITABLE for
/// writes, NX clear for instruction fetch. This is the check the
/// syscall copy path runs before touching a user pointer — VMA
/// validation says the range *should* be there, this says the
/// tables agree.
pub fn user_accessible<S: TableStore>(
    store: &S,
    root_phys: u64,
    va: u64,
    write: bool,
    exec: bool,
) -> bool {
    if !is_canonical(va) || va >> 47 != 0 || root_phys & !ADDR_MASK != 0 {
        return false;
    }
    // The CPU ANDs USER and WRITABLE across every level and XD
    // at any level blocks execution; reserved bits fault. Check
    // all of it, not just the leaf, or the syscall copy path
    // trusts a range the CPU will fault on (or worse, alias).
    let level_ok = |e: u64, level: u8| {
        entry_valid(e, level)
            && e & flags::USER != 0
            && (!write || e & flags::WRITABLE != 0)
            && (!exec || e & flags::NO_EXECUTE == 0)
    };
    let (i4, i3, i2, i1) = indices(va);
    let e4 = store.table(root_phys)[i4];
    if !level_ok(e4, 4) {
        return false;
    }
    let e3 = store.table(entry_addr(e4))[i3];
    if !level_ok(e3, 3) {
        return false;
    }
    if e3 & flags::HUGE != 0 {
        return true;
    }
    let e2 = store.table(entry_addr(e3))[i2];
    if !level_ok(e2, 2) {
        return false;
    }
    if e2 & flags::HUGE != 0 {
        return true;
    }
    let e1 = store.table(entry_addr(e2))[i1];
    level_ok(e1, 1)
}

/// Clear one 4 KiB leaf (brk shrink / teardown). Returns the frame
/// that was mapped, if any. Intermediate tables are left in place
/// (reclaiming them needs reference counts — later rung).
pub fn unmap_page_4k<S: TableStore>(store: &mut S, root_phys: u64, va: u64) -> Option<u64> {
    // Exact page only: an unaligned va must not silently unmap
    // the page containing it.
    if !is_canonical(va) || !va.is_multiple_of(PAGE_SIZE) || root_phys & !ADDR_MASK != 0 {
        return None;
    }
    let (i4, i3, i2, i1) = indices(va);
    let e4 = store.table(root_phys)[i4];
    if !entry_valid(e4, 4) {
        return None;
    }
    let e3 = store.table(entry_addr(e4))[i3];
    if !entry_valid(e3, 3) || e3 & flags::HUGE != 0 {
        return None;
    }
    let e2 = store.table(entry_addr(e3))[i2];
    if !entry_valid(e2, 2) || e2 & flags::HUGE != 0 {
        return None;
    }
    let pt = entry_addr(e2);
    let e1 = store.table(pt)[i1];
    if !entry_valid(e1, 1) {
        return None;
    }
    store.table_mut(pt)[i1] = 0;
    Some(entry_addr(e1))
}

/// High-half virtual addresses for stacks. Each stack gets a slot
/// with a guard page at the bottom of the slot: the guard is simply
/// never mapped, so an overflow faults instead of corrupting
/// whatever lives below. Layout (slot = guard + stack):
/// kernel stack, double-fault IST stack, NMI IST stack.
pub const STACK_VA_BASE: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_STACK_PAGES: u64 = 16; // 64 KiB
pub const IST_STACK_PAGES: u64 = 4; // 16 KiB each

pub const fn kernel_stack_guard_va() -> u64 {
    STACK_VA_BASE
}
pub const fn kernel_stack_base_va() -> u64 {
    STACK_VA_BASE + PAGE_SIZE
}
pub const fn kernel_stack_top_va() -> u64 {
    kernel_stack_base_va() + KERNEL_STACK_PAGES * PAGE_SIZE
}
pub const fn df_stack_guard_va() -> u64 {
    kernel_stack_top_va()
}
pub const fn df_stack_top_va() -> u64 {
    df_stack_guard_va() + PAGE_SIZE + IST_STACK_PAGES * PAGE_SIZE
}
pub const fn nmi_stack_guard_va() -> u64 {
    df_stack_top_va()
}
pub const fn nmi_stack_top_va() -> u64 {
    nmi_stack_guard_va() + PAGE_SIZE + IST_STACK_PAGES * PAGE_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake frame pool: phys address = index * 4096.
    struct FakeStore {
        frames: [[u64; 512]; 24],
        next: usize,
    }

    impl FakeStore {
        fn new() -> Self {
            FakeStore {
                frames: [[0; 512]; 24],
                next: 0,
            }
        }
    }

    impl TableStore for FakeStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= self.frames.len() {
                return None;
            }
            let phys = self.next as u64 * PAGE_SIZE;
            self.frames[self.next] = [0; 512];
            self.next += 1;
            Some(phys)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }

    #[test]
    fn indices_and_canonical() {
        assert_eq!(indices(0), (0, 0, 0, 0));
        assert_eq!(indices(0xFFFF_8000_0000_0000), (256, 0, 0, 0));
        assert_eq!(indices(0x0000_7FFF_FFFF_F000), (255, 511, 511, 511));
        assert!(is_canonical(0xFFFF_8000_0000_0000));
        assert!(is_canonical(0x0000_7FFF_FFFF_FFFF));
        assert!(!is_canonical(0x0000_8000_0000_0000));
        assert!(!is_canonical(0xFFFF_0000_0000_0000));
    }

    #[test]
    fn proof17_user_global_leaf_never_vouched_or_split() {
        // map_page_4k refuses to create a USER|GLOBAL leaf (a
        // global TLB entry survives address-space switches);
        // a forged one already in the tables must not be
        // vouched for by translate/user_accessible, nor
        // propagated into 512 split placeholders.
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        // Forge the 2 MiB leaf covering 0 as USER|GLOBAL.
        let pdpt = entry_addr(store.table(stats.root_phys)[0]);
        let pd = entry_addr(store.table(pdpt)[0]);
        store.table_mut(pd)[0] |= flags::USER | flags::GLOBAL;
        assert_eq!(translate(&store, stats.root_phys, 0x1000), None);
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x1000,
            false,
            false
        ));
        assert!(map_page_4k(
            &mut store,
            stats.root_phys,
            0x1000,
            0x1000,
            flags::PRESENT | flags::USER,
        )
        .is_err());
        // The failed split left the huge leaf untouched.
        assert!(store.table(pd)[0] & flags::HUGE != 0);
    }

    #[test]
    fn identity_gib_sizing() {
        assert_eq!(identity_gib_needed(256 * 1024 * 1024), Ok(4)); // MMIO window
        assert_eq!(identity_gib_needed(4 * GIB), Ok(4));
        assert_eq!(identity_gib_needed(4 * GIB + 1), Ok(5));
        assert_eq!(identity_gib_needed(64 * GIB), Ok(64));
        assert!(identity_gib_needed(513 * GIB).is_err());
    }

    #[test]
    fn identity_map_translates() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        assert_eq!(stats.tables_used, 6); // PML4 + PDPT + 4 PDs
        for va in [
            0u64,
            0x1000,
            0x10_0000,
            0x8000_0000,
            0xFEE0_0000,
            0xFFFF_F000,
        ] {
            let t = translate(&store, stats.root_phys, va).unwrap();
            assert_eq!(t.phys, va, "va {va:#x}");
            assert_eq!(t.page_size, HUGE_PAGE_SIZE);
            assert!(t.flags & flags::WRITABLE != 0);
            assert!(t.flags & flags::USER == 0);
        }
        // Beyond the identity map: unmapped.
        assert_eq!(translate(&store, stats.root_phys, 4 * GIB), None);
    }

    #[test]
    fn map_4k_high_stack_with_guard() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        let pa = 0x20_0000u64;
        for i in 0..KERNEL_STACK_PAGES {
            map_page_4k(
                &mut store,
                stats.root_phys,
                kernel_stack_base_va() + i * PAGE_SIZE,
                pa + i * PAGE_SIZE,
                flags::PRESENT | flags::WRITABLE | flags::NO_EXECUTE,
            )
            .unwrap();
        }
        // Guard page below the stack stays unmapped.
        assert_eq!(
            translate(&store, stats.root_phys, kernel_stack_guard_va()),
            None
        );
        let t = translate(&store, stats.root_phys, kernel_stack_top_va() - 8).unwrap();
        assert_eq!(t.phys, pa + KERNEL_STACK_PAGES * PAGE_SIZE - 8);
        assert_eq!(t.page_size, PAGE_SIZE);
        assert!(t.flags & flags::NO_EXECUTE != 0);
        // Identity map still intact alongside the high mapping.
        assert_eq!(
            translate(&store, stats.root_phys, 0x1000).unwrap().phys,
            0x1000
        );
    }

    #[test]
    fn map_4k_splits_huge_page_for_mmio() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        // LAPIC page becomes uncacheable; neighbours stay identity.
        map_page_4k(
            &mut store,
            stats.root_phys,
            0xFEE0_0000,
            0xFEE0_0000,
            flags::MMIO_UC,
        )
        .unwrap();
        let t = translate(&store, stats.root_phys, 0xFEE0_0000).unwrap();
        assert_eq!(t.page_size, PAGE_SIZE);
        assert!(t.flags & flags::CACHE_DISABLE != 0);
        let neighbour = translate(&store, stats.root_phys, 0xFEE0_1000).unwrap();
        assert_eq!(neighbour.phys, 0xFEE0_1000);
        assert_eq!(neighbour.page_size, PAGE_SIZE); // split, but identity
        assert!(neighbour.flags & flags::CACHE_DISABLE == 0);
        // A different huge page is untouched.
        assert_eq!(
            translate(&store, stats.root_phys, 0xFEC0_0000)
                .unwrap()
                .page_size,
            HUGE_PAGE_SIZE
        );
    }

    #[test]
    fn map_4k_rejects_bad_addresses() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        assert!(matches!(
            map_page_4k(
                &mut store,
                stats.root_phys,
                0x0000_8000_0000_0000,
                0x1000,
                3
            ),
            Err(PagingError::NonCanonical(_))
        ));
        assert!(matches!(
            map_page_4k(&mut store, stats.root_phys, 0x1001, 0x1000, 3),
            Err(PagingError::Misaligned(_))
        ));
    }

    #[test]
    fn user_page_in_identity_root_is_ring3_reachable() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        // Text page RX user at 0x400000 (splits the identity huge
        // page), data page RW+NX user next to it.
        map_page_4k(
            &mut store,
            stats.root_phys,
            0x400000,
            0x300000,
            flags::PRESENT | flags::USER,
        )
        .unwrap();
        map_page_4k(
            &mut store,
            stats.root_phys,
            0x401000,
            0x301000,
            flags::PRESENT | flags::USER | flags::WRITABLE | flags::NO_EXECUTE,
        )
        .unwrap();
        assert!(user_accessible(
            &store,
            stats.root_phys,
            0x400078,
            false,
            true
        ));
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x400078,
            true,
            false
        ));
        assert!(user_accessible(
            &store,
            stats.root_phys,
            0x401000,
            true,
            false
        ));
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x401000,
            false,
            true
        ));
        // Neighbouring identity page (split, supervisor) and a far
        // identity huge page stay unreachable from ring 3, as does
        // the high kernel stack.
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x402000,
            false,
            false
        ));
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x800000,
            false,
            false
        ));
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            kernel_stack_top_va() - 8,
            false,
            false
        ));
        // Unmap returns the frame and revokes access.
        assert_eq!(
            unmap_page_4k(&mut store, stats.root_phys, 0x401000),
            Some(0x301000)
        );
        assert!(!user_accessible(
            &store,
            stats.root_phys,
            0x401000,
            false,
            false
        ));
        assert_eq!(unmap_page_4k(&mut store, stats.root_phys, 0x401000), None);
    }
    #[test]
    fn proof7_remap_present_leaf_must_be_identical() {
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        let va = 0x40_0000u64;
        // Split the huge page for an uncacheable MMIO mapping.
        map_page_4k(&mut store, stats.root_phys, va, va, flags::MMIO_UC).unwrap();
        // Identical remap is idempotent (LAPIC address may be
        // named twice by MADT and the MSR base).
        map_page_4k(&mut store, stats.root_phys, va, va, flags::MMIO_UC).unwrap();
        // Retargeting a present leaf, or widening it to user /
        // executable, silently aliases whatever the old frame
        // held: refused, mapping unchanged.
        assert!(map_page_4k(&mut store, stats.root_phys, va, 0x50_0000, flags::MMIO_UC).is_err());
        assert!(map_page_4k(
            &mut store,
            stats.root_phys,
            va,
            va,
            flags::MMIO_UC | flags::USER
        )
        .is_err());
        let t = translate(&store, stats.root_phys, va).unwrap();
        assert_eq!(t.phys, va);
        assert_eq!(t.flags & flags::USER, 0);
    }

    #[test]
    fn proof20_user_leaf_must_not_alias_page_table_frame() {
        // Mapping the PML4 frame itself user-writable would let
        // ring 3 rewrite its own page tables.
        let mut store = FakeStore::new();
        let stats = build_identity(&mut store, 4).unwrap();
        let va = 0x40_0000u64;
        assert!(map_page_4k(
            &mut store,
            stats.root_phys,
            va,
            stats.root_phys,
            flags::USER | flags::WRITABLE
        )
        .is_err());
        assert!(!user_accessible(&store, stats.root_phys, va, true, false));
        // The identity huge page is untouched by the refusal.
        let t = translate(&store, stats.root_phys, va).unwrap();
        assert_eq!(t.phys, va);
        assert_eq!(t.page_size, HUGE_PAGE_SIZE);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    struct Store {
        frames: [[u64; 512]; 24],
        next: usize,
    }
    impl TableStore for Store {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= 24 {
                return None;
            }
            let p = self.next as u64 * PAGE_SIZE;
            self.next += 1;
            Some(p)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }
    #[test]
    fn identity_huge_gib_error_does_not_overflow() {
        let mut s = Store {
            frames: [[0; 512]; 24],
            next: 0,
        };
        assert!(build_identity(&mut s, u64::MAX).is_err());
    }
    #[test]
    fn map_rejects_pa_outside_entry_addr_field() {
        let mut s = Store {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        assert!(map_page_4k(&mut s, stats.root_phys, 0x40_0000, 1 << 52, flags::PRESENT).is_err());
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            0x40_0000,
            u64::MAX - 4095,
            flags::PRESENT
        )
        .is_err());
    }
    #[test]
    fn noncanonical_alias_does_not_translate_or_unmap() {
        let mut s = Store {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        map_page_4k(
            &mut s,
            stats.root_phys,
            0x40_0000,
            0x30_0000,
            flags::PRESENT | flags::USER,
        )
        .unwrap();
        let alias = 0x40_0000 | (1u64 << 47); // non-canonical, same indices
        assert_eq!(translate(&s, stats.root_phys, alias), None);
        assert_eq!(unmap_page_4k(&mut s, stats.root_phys, alias), None);
        assert!(translate(&s, stats.root_phys, 0x40_0000).is_some());
    }
    #[test]
    fn invalid_leaf_flags_and_partial_linking() {
        let mut s = Store {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        // Address bits smuggled in leaf_flags retarget the leaf.
        assert!(matches!(
            map_page_4k(&mut s, stats.root_phys, 0x40_0000, 0x30_0000, 0x50_0000),
            Err(PagingError::InvalidFlags(_))
        ));
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            0x40_0000,
            0x30_0000,
            flags::PRESENT | flags::HUGE
        )
        .is_err());
        // Out of frames for a 3-table path: nothing gets linked.
        s.next = 23;
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            kernel_stack_base_va(),
            0x30_0000,
            flags::PRESENT | flags::WRITABLE | flags::NO_EXECUTE
        )
        .is_err());
        assert_eq!(s.frames[0][256], 0);
        // Unaligned unmap does not unmap the containing page.
        let mut s = Store {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        map_page_4k(
            &mut s,
            stats.root_phys,
            0x40_0000,
            0x30_0000,
            flags::PRESENT | flags::USER | flags::WRITABLE,
        )
        .unwrap();
        assert_eq!(unmap_page_4k(&mut s, stats.root_phys, 0x40_0001), None);
        assert!(translate(&s, stats.root_phys, 0x40_0000).is_some());
        // Intermediate read-only: CPU ANDs WRITABLE across levels.
        s.frames[2][2] &= !flags::WRITABLE; // PD entry for 4 MiB
        assert!(!user_accessible(
            &s,
            stats.root_phys,
            0x40_0000,
            true,
            false
        ));
        assert!(user_accessible(
            &s,
            stats.root_phys,
            0x40_0000,
            false,
            false
        ));
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    struct DupStore {
        frames: [[u64; 512]; 24],
        next: usize,
        dup_at: usize,
    }
    impl TableStore for DupStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= 24 {
                return None;
            }
            // At dup_at, hand back frame 0 again (already in use).
            let p = if self.next == self.dup_at {
                0
            } else {
                self.next as u64 * PAGE_SIZE
            };
            self.next += 1;
            Some(p)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }
    #[test]
    fn duplicate_table_frames_rejected_before_linking() {
        // Identity build: PDPT frame duplicates the root frame.
        let mut s = DupStore {
            frames: [[0; 512]; 24],
            next: 0,
            dup_at: 1,
        };
        assert!(build_identity(&mut s, 4).is_err());
        assert!(s.frames.iter().all(|f| f.iter().all(|&e| e == 0)));
        // map_page_4k: fresh PT duplicates the root frame.
        let mut s = DupStore {
            frames: [[0; 512]; 24],
            next: 0,
            dup_at: usize::MAX,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        s.dup_at = s.next;
        let before = s.frames[0][256];
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            kernel_stack_base_va(),
            0x30_0000,
            flags::PRESENT | flags::WRITABLE | flags::NO_EXECUTE
        )
        .is_err());
        assert_eq!(s.frames[0][256], before);
    }
    #[test]
    fn reserved_bits_in_existing_path_rejected_before_mutation() {
        let mut s = DupStore {
            frames: [[0; 512]; 24],
            next: 0,
            dup_at: usize::MAX,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        // Forge a reserved bit into the PDPT entry for GiB 0.
        s.frames[1][0] |= 1 << 52;
        let before = s.frames[1][0];
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            0x40_0000,
            0x30_0000,
            flags::PRESENT | flags::USER
        )
        .is_err());
        assert_eq!(s.frames[1][0], before);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    struct Store {
        frames: [[u64; 512]; 8],
        next: usize,
    }
    impl TableStore for Store {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= self.frames.len() {
                return None;
            }
            let p = self.next as u64 * PAGE_SIZE;
            self.frames[self.next] = [0; 512];
            self.next += 1;
            Some(p)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }
    #[test]
    fn misaligned_huge_page_phys_is_reserved_not_truncated() {
        // 2 MiB leaf whose phys field has low bits set: the CPU
        // faults on the reserved bits; translate must not vouch
        // for the truncated base, and split must not proceed.
        let mut s = Store {
            frames: [[0; 512]; 8],
            next: 0,
        };
        let stats = build_identity(&mut s, 4).unwrap();
        let pd = entry_addr(s.table(entry_addr(s.table(stats.root_phys)[0]))[0]);
        s.table_mut(pd)[0] = 0x1000 | flags::PRESENT | flags::WRITABLE | flags::HUGE;
        assert_eq!(translate(&s, stats.root_phys, 0), None);
        let before = s.table(pd)[0];
        assert!(map_page_4k(
            &mut s,
            stats.root_phys,
            0,
            0x20_0000,
            flags::PRESENT | flags::WRITABLE
        )
        .is_err());
        assert_eq!(s.table(pd)[0], before);
        // 1 GiB leaf, same reserved-bit shape, user-accessible bits set.
        let mut s = Store {
            frames: [[0; 512]; 8],
            next: 0,
        };
        s.frames[0][0] = 0x1000 | flags::PRESENT | flags::WRITABLE | flags::USER;
        s.frames[1][0] =
            (GIB + 0x1000) | flags::PRESENT | flags::WRITABLE | flags::USER | flags::HUGE;
        assert_eq!(translate(&s, 0, 0), None);
        assert!(!user_accessible(&s, 0, 0, true, false));
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_translate_reports_effective_flags_and_global_user_refused() {
        let mut store = Store {
            frames: [[0; 512]; 8],
            next: 0,
        };
        let stats = build_identity(&mut store, 4).unwrap();
        // User leaf under supervisor intermediates is not
        // user-accessible; translate must not report USER /
        // WRITABLE the CPU would not grant, and an NX
        // intermediate must show in the effective flags.
        map_page_4k(
            &mut store,
            stats.root_phys,
            0x400000,
            0x300000,
            flags::PRESENT | flags::USER | flags::WRITABLE,
        )
        .unwrap();
        // Demote intermediates back to supervisor read-only NX
        // (forged/demoted path the walk must report honestly).
        let root = stats.root_phys;
        let e4 = store.table(root)[0];
        store.table_mut(root)[0] = (e4 & ADDR_MASK) | flags::PRESENT | flags::NO_EXECUTE;
        let t = translate(&store, root, 0x400000).unwrap();
        assert_eq!(t.flags & flags::USER, 0, "effective USER");
        assert_eq!(t.flags & flags::WRITABLE, 0, "effective WRITABLE");
        assert_ne!(t.flags & flags::NO_EXECUTE, 0, "effective NX");
        assert!(!user_accessible(&store, root, 0x400000, true, false));
        // GLOBAL user pages survive address-space switches:
        // never a legitimate leaf combination here.
        assert!(map_page_4k(
            &mut store,
            root,
            0x800000,
            0x310000,
            flags::PRESENT | flags::USER | flags::GLOBAL,
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;

    struct FakeStore {
        frames: [[u64; 512]; 24],
        next: usize,
    }

    impl TableStore for FakeStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= self.frames.len() {
                return None;
            }
            let phys = self.next as u64 * PAGE_SIZE;
            self.frames[self.next] = [0; 512];
            self.next += 1;
            Some(phys)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }

    #[test]
    fn proof23_user_leaf_in_kernel_half_is_refused() {
        // Seeded: map_page_4k accepted a USER leaf at a
        // kernel-half canonical VA, creating a ring-3-accessible
        // mapping (and USER intermediates) in the half
        // user_accessible already refuses to vouch for. A user
        // leaf is only legitimate in the user half.
        let mut store = FakeStore {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let stats = build_identity(&mut store, 4).unwrap();
        for va in [STACK_VA_BASE, 0xFFFF_FFFF_FFFF_F000] {
            assert_eq!(
                map_page_4k(
                    &mut store,
                    stats.root_phys,
                    va,
                    0x20_0000,
                    flags::PRESENT | flags::USER | flags::WRITABLE | flags::NO_EXECUTE,
                ),
                Err(PagingError::InvalidFlags(
                    flags::PRESENT | flags::USER | flags::WRITABLE | flags::NO_EXECUTE
                )),
                "va {va:#x}"
            );
            assert_eq!(translate(&store, stats.root_phys, va), None, "va {va:#x}");
        }
        // Supervisor kernel-half and USER user-half still map.
        map_page_4k(
            &mut store,
            stats.root_phys,
            kernel_stack_base_va(),
            0x20_0000,
            flags::PRESENT | flags::WRITABLE | flags::NO_EXECUTE,
        )
        .unwrap();
        map_page_4k(
            &mut store,
            stats.root_phys,
            0x40_0000,
            0x21_0000,
            flags::PRESENT | flags::USER | flags::NO_EXECUTE,
        )
        .unwrap();
        assert!(user_accessible(
            &store,
            stats.root_phys,
            0x40_0000,
            false,
            false
        ));
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    struct FakeStore {
        frames: [[u64; 512]; 24],
        next: usize,
    }
    impl TableStore for FakeStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.next >= self.frames.len() {
                return None;
            }
            let phys = self.next as u64 * PAGE_SIZE;
            self.frames[self.next] = [0; 512];
            self.next += 1;
            Some(phys)
        }
        fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(phys / PAGE_SIZE) as usize]
        }
        fn table(&self, phys: u64) -> &[u64; 512] {
            &self.frames[(phys / PAGE_SIZE) as usize]
        }
    }
    fn store() -> (FakeStore, u64) {
        let mut s = FakeStore {
            frames: [[0; 512]; 24],
            next: 0,
        };
        let root = build_identity(&mut s, 4).unwrap().root_phys;
        (s, root)
    }

    #[test]
    fn proof34_identical_remap_ignores_accessed_dirty() {
        // The CPU sets ACCESSED/DIRTY on a live leaf; an
        // identical remap (the LAPIC-named-twice case) then
        // compared unequal and was refused as AlreadyMapped.
        let (mut s, root) = store();
        let leaf = flags::PRESENT | flags::WRITABLE | flags::NO_EXECUTE;
        map_page_4k(&mut s, root, 0x40_0000, 0x30_0000, leaf).unwrap();
        // Simulate CPU A/D updates on the leaf.
        let (i4, i3, i2, i1) = indices(0x40_0000);
        let pdpt = entry_addr(s.table(root)[i4]);
        let pd = entry_addr(s.table(pdpt)[i3]);
        let pt = entry_addr(s.table(pd)[i2]);
        s.table_mut(pt)[i1] |= flags::ACCESSED | flags::DIRTY;
        map_page_4k(&mut s, root, 0x40_0000, 0x30_0000, leaf)
            .expect("identical remap refused over CPU A/D bits");
        // A genuinely different frame still refuses.
        assert!(map_page_4k(&mut s, root, 0x40_0000, 0x31_0000, leaf).is_err());
    }

    #[test]
    fn proof34_user_leaf_below_low_reserve_refused() {
        // A USER leaf naming a frame below the 1 MiB reserve
        // hands ring 3 the IVT/BDA/legacy area; the table-
        // frame check only covered frames on this path.
        let (mut s, root) = store();
        for pa in [0u64, 0x8000, 0xF_F000] {
            assert!(
                map_page_4k(
                    &mut s,
                    root,
                    0x40_0000,
                    pa,
                    flags::PRESENT | flags::USER | flags::NO_EXECUTE,
                )
                .is_err(),
                "user leaf to low frame {pa:#x} mapped"
            );
            assert!(!user_accessible(&s, root, 0x40_0000, false, false));
        }
        // Supervisor identity-style low mapping and a user
        // leaf at/above the reserve still map.
        map_page_4k(
            &mut s,
            root,
            0x40_0000,
            0x10_0000,
            flags::PRESENT | flags::USER,
        )
        .unwrap();
        assert!(user_accessible(&s, root, 0x40_0000, false, false));
    }
}
