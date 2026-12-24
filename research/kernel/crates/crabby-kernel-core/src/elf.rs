//! ELF64 loader, subset implementation: parse + validate a static
//! x86-64 ELF executable and produce a page-level load plan. Pure
//! logic over `&[u8]` — mapping pages, copying bytes, and jumping to
//! ring 3 are the shell's job (`uefi/user_hw.rs`).
//!
//! Supported subset, stated plainly:
//! * ELF64, little-endian, `EM_X86_64`, `ET_EXEC` or `ET_DYN`
//!   (position-independent, loaded at a caller-chosen page-aligned
//!   bias; no relocations are applied — the image must be truly
//!   position-independent or linked at its load address).
//! * Static only: `PT_INTERP` / `PT_DYNAMIC` are rejected, not
//!   ignored. No TLS (`PT_TLS` rejected), no GNU-stack semantics
//!   (`PT_GNU_STACK` noted but our stack is always NX).
//! * `PT_LOAD` segments only are mapped, W^X enforced per segment
//!   *and* per mapped page (two segments sharing a page may not
//!   union into writable+executable).
//! * Every loadable byte must land in the user half
//!   ([`USER_VA_MIN`]..[`USER_VA_MAX`]); entry must be inside an
//!   executable segment's file-backed range.
//! * Bounds are checked with overflow-safe arithmetic throughout:
//!   a hostile ELF is the expected input class for a loader, so
//!   every offset/length pair is validated before it is trusted.
//!
//! Not supported (later rungs): dynamic linking, relocations,
//! `PT_TLS`, core files, 32-bit ELF, big-endian, section headers
//! (ignored entirely — program headers are the loader contract).

pub const PAGE_SIZE: u64 = 4096;
/// User address-space window. Below 1 MiB stays unmapped (null-page
/// + real-mode leftovers); the top is the canonical low-half limit
/// minus a guard region the stack lives under.
pub const USER_VA_MIN: u64 = 0x10_0000;
pub const USER_VA_MAX: u64 = 0x0000_8000_0000_0000;
/// Caps so a hostile header cannot make the shell allocate without
/// bound. 16 MiB of mapped image / 16 load segments is far beyond
/// the init programs this rung loads.
pub const MAX_LOAD_SEGMENTS: usize = 16;
pub const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_PROGRAM_HEADERS: u16 = 64;

pub mod pt {
    pub const NULL: u32 = 0;
    pub const LOAD: u32 = 1;
    pub const DYNAMIC: u32 = 2;
    pub const INTERP: u32 = 3;
    pub const NOTE: u32 = 4;
    pub const PHDR: u32 = 6;
    pub const TLS: u32 = 7;
    pub const GNU_EH_FRAME: u32 = 0x6474_E550;
    pub const GNU_STACK: u32 = 0x6474_E551;
    pub const GNU_RELRO: u32 = 0x6474_E552;
    pub const GNU_PROPERTY: u32 = 0x6474_E553;
}

pub mod pf {
    pub const X: u32 = 1;
    pub const W: u32 = 2;
    pub const R: u32 = 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    TooSmall,
    BadMagic,
    Not64Bit,
    NotLittleEndian,
    BadVersion,
    NotExecutable, // e_type not ET_EXEC/ET_DYN
    WrongMachine,
    BadHeaderSize,
    ProgramHeadersOutOfBounds,
    TooManyProgramHeaders,
    NoLoadSegments,
    TooManyLoadSegments,
    DynamicNotSupported,
    InterpNotSupported,
    TlsNotSupported,
    SegmentOutOfBounds, // file range outside the image bytes
    SegmentOverflow,    // vaddr+memsz wraps
    FileszExceedsMemsz,
    EmptySegment,
    BadAlignment, // p_align not a power of two, or vaddr/offset incongruent
    WriteExecute,
    /// Segments sharing a page with differing permissions:
    /// the page PTE would union them, widening the stricter one.
    MixedPagePermissions, // W+X segment or page
    NoPermissions,    // PT_LOAD with no R/W/X at all
    UnknownFlags,     // flag bits outside R/W/X
    OutsideUserSpace, // segment or entry outside the user window
    EntryNotExecutable,
    ImageTooLarge,
    LoadBiasNotAligned,
    LoadBiasForExec, // ET_EXEC must load at bias 0
    /// Two PT_LOAD byte ranges overlap: which segment's bytes
    /// (or BSS zeroes) win would depend on copy order.
    OverlappingSegments,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    /// Virtual address with load bias already applied.
    pub vaddr: u64,
    pub memsz: u64,
    pub file_offset: u64,
    pub filesz: u64,
    pub flags: u32,
}

impl LoadSegment {
    pub fn end(&self) -> u64 {
        self.vaddr.saturating_add(self.memsz)
    }
    pub fn page_start(&self) -> u64 {
        self.vaddr & !(PAGE_SIZE - 1)
    }
    pub fn page_end(&self) -> u64 {
        self.end().div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE)
    }
    pub fn readable(&self) -> bool {
        self.flags & pf::R != 0
    }
    pub fn writable(&self) -> bool {
        self.flags & pf::W != 0
    }
    pub fn executable(&self) -> bool {
        self.flags & pf::X != 0
    }
}

/// Does this segment satisfy every invariant `parse` enforces?
/// `ElfImage`/`LoadSegment` fields are pub, so consumers of a
/// hand-built image must re-check instead of trusting them.
pub(crate) fn segment_is_valid(seg: &LoadSegment) -> bool {
    seg.memsz > 0
        && seg.filesz <= seg.memsz
        && seg.flags & !(pf::R | pf::W | pf::X) == 0
        && seg.readable()
        && !(seg.writable() && seg.executable())
        && seg.vaddr >= USER_VA_MIN
        && seg
            .vaddr
            .checked_add(seg.memsz)
            .is_some_and(|end| end <= USER_VA_MAX)
        // file_offset+filesz must not wrap: the shell slices the
        // image at copy offsets derived from these fields.
        && seg.file_offset.checked_add(seg.filesz).is_some()
}

/// A validated image, ready for the shell to map.
#[derive(Debug, Clone, Copy)]
pub struct ElfImage {
    pub entry: u64,
    pub is_dyn: bool,
    pub load_bias: u64,
    pub segments: [Option<LoadSegment>; MAX_LOAD_SEGMENTS],
    pub segment_count: usize,
    /// Lowest / highest mapped page (page-aligned, end exclusive).
    pub map_start: u64,
    pub map_end: u64,
    /// `AT_PHDR` value if the program headers are inside a load
    /// segment, else 0.
    pub phdr_vaddr: u64,
    pub phent_size: u16,
    pub phnum: u16,
}

fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn rd64(b: &[u8], off: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(v)
}

/// Parse and validate `bytes` as a static ELF64 x86-64 executable.
/// `load_bias` applies to `ET_DYN` only and must be page-aligned.
pub fn parse(bytes: &[u8], load_bias: u64) -> Result<ElfImage, ElfError> {
    // e_ident + fixed header fields: 64-byte ELF64 header.
    if bytes.len() < 64 {
        return Err(ElfError::TooSmall);
    }
    if bytes[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(ElfError::BadMagic);
    }
    if bytes[4] != 2 {
        return Err(ElfError::Not64Bit); // ELFCLASS64
    }
    if bytes[5] != 1 {
        return Err(ElfError::NotLittleEndian); // ELFDATA2LSB
    }
    if bytes[6] != 1 {
        return Err(ElfError::BadVersion); // EV_CURRENT
    }
    // OSABI: SysV (0) or GNU (3) only -- a FreeBSD/standalone
    // image expects a different syscall/ABI contract than this
    // loader provides. ABI version and e_ident padding are
    // zero for both, and e_flags must be 0 on x86-64.
    if !matches!(bytes[7], 0 | 3) || bytes[8] != 0 || bytes[9..16].iter().any(|&b| b != 0) {
        return Err(ElfError::BadVersion);
    }
    if rd32(bytes, 48) != 0 {
        return Err(ElfError::BadVersion); // e_flags
    }
    let e_type = rd16(bytes, 16);
    let is_dyn = match e_type {
        2 => false, // ET_EXEC
        3 => true,  // ET_DYN
        _ => return Err(ElfError::NotExecutable),
    };
    if rd16(bytes, 18) != 62 {
        return Err(ElfError::WrongMachine); // EM_X86_64
    }
    if rd32(bytes, 20) != 1 {
        return Err(ElfError::BadVersion);
    }
    if !load_bias.is_multiple_of(PAGE_SIZE) {
        return Err(ElfError::LoadBiasNotAligned);
    }
    if !is_dyn && load_bias != 0 {
        return Err(ElfError::LoadBiasForExec);
    }
    let entry_raw = rd64(bytes, 24);
    let phoff = rd64(bytes, 32);
    let ehsize = rd16(bytes, 52);
    let phentsize = rd16(bytes, 54);
    let phnum = rd16(bytes, 56);
    if ehsize != 64 || phentsize != 56 {
        return Err(ElfError::BadHeaderSize);
    }
    if phnum == 0 || phnum > MAX_PROGRAM_HEADERS {
        return Err(ElfError::TooManyProgramHeaders);
    }
    let ph_bytes = (phnum as u64) * (phentsize as u64);
    let ph_end = phoff
        .checked_add(ph_bytes)
        .ok_or(ElfError::ProgramHeadersOutOfBounds)?;
    if phoff < 64 || ph_end > bytes.len() as u64 {
        return Err(ElfError::ProgramHeadersOutOfBounds);
    }

    let mut image = ElfImage {
        entry: 0,
        is_dyn,
        load_bias,
        segments: [None; MAX_LOAD_SEGMENTS],
        segment_count: 0,
        map_start: u64::MAX,
        map_end: 0,
        phdr_vaddr: 0,
        phent_size: phentsize,
        phnum,
    };

    for i in 0..phnum as usize {
        let off = phoff as usize + i * phentsize as usize;
        let p_type = rd32(bytes, off);
        if p_type != pt::LOAD {
            match p_type {
                pt::DYNAMIC => return Err(ElfError::DynamicNotSupported),
                pt::INTERP => return Err(ElfError::InterpNotSupported),
                pt::TLS => return Err(ElfError::TlsNotSupported),
                _ => {}
            }
            // Non-LOAD headers are not mapped, but the ones
            // naming file bytes or stack semantics must not
            // lie: a PT_PHDR disagreeing with the actual
            // table, an executable-stack request our NX stack
            // cannot honor, or a NOTE/EH_FRAME range outside
            // the file are refused, not silently ignored.
            let flags = rd32(bytes, off + 4);
            let p_offset = rd64(bytes, off + 8);
            let p_vaddr = rd64(bytes, off + 16);
            let p_filesz = rd64(bytes, off + 32);
            let p_memsz = rd64(bytes, off + 40);
            if flags & !(pf::R | pf::W | pf::X) != 0 || p_filesz > p_memsz {
                return Err(ElfError::UnknownFlags);
            }
            if p_type == pt::GNU_STACK && flags & pf::X != 0 {
                return Err(ElfError::WriteExecute);
            }
            if p_filesz > 0
                && p_offset
                    .checked_add(p_filesz)
                    .is_none_or(|end| end > bytes.len() as u64)
            {
                return Err(ElfError::SegmentOutOfBounds);
            }
            if p_type == pt::PHDR
                && (p_offset != phoff
                    || p_filesz != ph_bytes
                    || p_memsz != ph_bytes
                    || p_vaddr.checked_add(load_bias).is_none())
            {
                return Err(ElfError::ProgramHeadersOutOfBounds);
            }
            continue;
        }
        let flags = rd32(bytes, off + 4);
        let p_offset = rd64(bytes, off + 8);
        let p_vaddr = rd64(bytes, off + 16);
        let p_filesz = rd64(bytes, off + 32);
        let p_memsz = rd64(bytes, off + 40);
        let p_align = rd64(bytes, off + 48);

        if flags & !(pf::R | pf::W | pf::X) != 0 {
            return Err(ElfError::UnknownFlags);
        }
        if flags == 0 || flags & pf::R == 0 {
            // x86-64 has no read-disable for present user pages;
            // a write/execute-only segment could not be honored,
            // so the subset requires R rather than silently
            // mapping it readable.
            return Err(ElfError::NoPermissions);
        }
        if flags & pf::W != 0 && flags & pf::X != 0 {
            return Err(ElfError::WriteExecute);
        }
        if p_memsz == 0 {
            return Err(ElfError::EmptySegment);
        }
        if p_filesz > p_memsz {
            return Err(ElfError::FileszExceedsMemsz);
        }
        if p_align > 1 {
            if !p_align.is_power_of_two() || p_align > 2 * 1024 * 1024 {
                return Err(ElfError::BadAlignment);
            }
            if p_vaddr % p_align != p_offset % p_align {
                return Err(ElfError::BadAlignment);
            }
        }
        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if file_end > bytes.len() as u64 {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let vaddr = p_vaddr
            .checked_add(load_bias)
            .ok_or(ElfError::SegmentOverflow)?;
        let end = vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::SegmentOverflow)?;
        if vaddr < USER_VA_MIN || end > USER_VA_MAX {
            return Err(ElfError::OutsideUserSpace);
        }
        if image.segment_count >= MAX_LOAD_SEGMENTS {
            return Err(ElfError::TooManyLoadSegments);
        }
        let seg = LoadSegment {
            vaddr,
            memsz: p_memsz,
            file_offset: p_offset,
            filesz: p_filesz,
            flags,
        };
        image.map_start = image.map_start.min(seg.page_start());
        image.map_end = image.map_end.max(seg.page_end());
        image.segments[image.segment_count] = Some(seg);
        image.segment_count += 1;
    }
    if image.segment_count == 0 {
        return Err(ElfError::NoLoadSegments);
    }
    // Byte-range overlap between load segments is ambiguous
    // (file bytes vs file bytes, or file bytes vs BSS zeroes);
    // sharing a page without overlapping bytes stays legal.
    {
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        let segs: [Option<LoadSegment>; MAX_LOAD_SEGMENTS] = image.segments;
        for (i, a) in segs[..live].iter().flatten().enumerate() {
            for b in segs[..live].iter().flatten().skip(i + 1) {
                if a.vaddr < b.end() && b.vaddr < a.end() {
                    return Err(ElfError::OverlappingSegments);
                }
            }
        }
    }
    // Cap *mapped* bytes (union of segment pages), not the span:
    // a sparse image with segments far apart maps few pages.
    // Per-page permission check rides the same walk over live
    // segments only (bounded by segment count, not span).
    {
        let mut mapped_pages: u64 = 0;
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        for (idx, seg) in image.segments[..live].iter().flatten().enumerate() {
            let mut va = seg.page_start();
            while va < seg.page_end() {
                // Count each page once, under its first covering
                // segment by identity: a duplicate segment must
                // not count the same page a second time.
                let first = image.segments[..live]
                    .iter()
                    .flatten()
                    .position(|o| va >= o.page_start() && va < o.page_end());
                if first == Some(idx) {
                    mapped_pages += 1;
                    if mapped_pages * PAGE_SIZE > MAX_IMAGE_BYTES {
                        return Err(ElfError::ImageTooLarge);
                    }
                    // All segments covering this page must agree
                    // on permissions exactly; a union would widen
                    // the stricter segment's bytes.
                    for o in image.segments[..live].iter().flatten() {
                        if va >= o.page_start() && va < o.page_end() && o.flags != seg.flags {
                            return Err(ElfError::MixedPagePermissions);
                        }
                    }
                }
                va += PAGE_SIZE;
            }
        }
    }

    let entry = entry_raw
        .checked_add(load_bias)
        .ok_or(ElfError::OutsideUserSpace)?;
    if !(USER_VA_MIN..USER_VA_MAX).contains(&entry) {
        return Err(ElfError::OutsideUserSpace);
    }
    let entry_ok = image
        .segments
        .iter()
        .flatten()
        .any(|s| s.executable() && entry >= s.vaddr && entry < s.vaddr + s.filesz);
    if !entry_ok {
        return Err(ElfError::EntryNotExecutable);
    }
    image.entry = entry;

    // AT_PHDR: only if the header table itself is file-backed
    // inside a load segment (the usual first-segment-covers-headers
    // layout). Otherwise report 0 rather than a dangling pointer.
    for seg in image.segments.iter().flatten() {
        if phoff >= seg.file_offset && ph_end <= seg.file_offset + seg.filesz {
            image.phdr_vaddr = seg.vaddr + (phoff - seg.file_offset);
            break;
        }
    }
    // A PT_PHDR segment must name exactly that table at
    // exactly that address (bias applied): AT_PHDR and the
    // segment disagreeing sends self-relocating code to the
    // wrong headers.
    for i in 0..phnum as usize {
        let off = phoff as usize + i * phentsize as usize;
        if rd32(bytes, off) == pt::PHDR {
            let claimed = rd64(bytes, off + 16).checked_add(load_bias);
            if image.phdr_vaddr == 0 || claimed != Some(image.phdr_vaddr) {
                return Err(ElfError::ProgramHeadersOutOfBounds);
            }
        }
    }
    Ok(image)
}

/// One file-backed copy into a mapped page: bytes
/// `image[file_offset..file_offset+len]` land at `page_va + dst_off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCopy {
    pub dst_off: u16,
    pub file_offset: u64,
    pub len: u16,
}

/// What the shell needs to map one page of the image.
#[derive(Debug, Clone, Copy)]
pub struct PageInfo {
    pub va: u64,
    /// Union of PF_* flags of segments covering this page.
    pub flags: u32,
    /// One slot per possible load segment: capping below
    /// MAX_LOAD_SEGMENTS would silently drop file bytes when
    /// many segments overlap one page.
    pub copies: [Option<PageCopy>; MAX_LOAD_SEGMENTS],
    pub copy_count: usize,
}

/// Load plan for the page at `va` (page-aligned), or `None` if no
/// segment covers it (a hole between segments stays unmapped).
/// Bytes not covered by any copy are zero (BSS + page padding) —
/// the shell zeroes every frame before copying, so nothing leaks
/// from a previous occupant.
pub fn page_info(image: &ElfImage, va: u64) -> Option<PageInfo> {
    if !va.is_multiple_of(PAGE_SIZE) {
        return None;
    }
    let page_end = va.checked_add(PAGE_SIZE)?;
    let mut info = PageInfo {
        va,
        flags: 0,
        copies: [None; MAX_LOAD_SEGMENTS],
        copy_count: 0,
    };
    // Only the first segment_count slots are live, and only
    // segments parse() would have accepted contribute flags/copies.
    let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
    // Forged overlapping segments covering this page have no
    // unambiguous copy plan (parse rejects them; re-check here).
    {
        let covering = |s: &&LoadSegment| {
            segment_is_valid(s) && va < s.page_end() && page_end > s.page_start()
        };
        for (i, a) in image.segments[..live]
            .iter()
            .flatten()
            .filter(covering)
            .enumerate()
        {
            for b in image.segments[..live]
                .iter()
                .flatten()
                .filter(covering)
                .skip(i + 1)
            {
                if a.vaddr < b.end() && b.vaddr < a.end() {
                    return None;
                }
            }
        }
    }
    for seg in image.segments[..live]
        .iter()
        .flatten()
        .filter(|s| segment_is_valid(s))
    {
        if va >= seg.page_end() || page_end <= seg.page_start() {
            continue;
        }
        info.flags |= seg.flags;
        // File-backed intersection of [seg.vaddr, seg.vaddr+filesz)
        // with this page.
        let file_start = seg.vaddr;
        let file_end = seg.vaddr.saturating_add(seg.filesz);
        let lo = file_start.max(va);
        let hi = file_end.min(page_end);
        if lo < hi && info.copy_count < info.copies.len() {
            info.copies[info.copy_count] = Some(PageCopy {
                dst_off: (lo - va) as u16,
                file_offset: seg.file_offset.saturating_add(lo - seg.vaddr),
                len: (hi - lo) as u16,
            });
            info.copy_count += 1;
        }
    }
    // Mixed permissions on one page (forged image): parse()
    // refuses them because the PTE would union and widen the
    // stricter segment; re-check here, not only for W+X.
    {
        let mut page_flags: Option<u32> = None;
        for seg in image.segments[..live]
            .iter()
            .flatten()
            .filter(|s| segment_is_valid(s))
        {
            if va >= seg.page_end() || page_end <= seg.page_start() {
                continue;
            }
            match page_flags {
                None => page_flags = Some(seg.flags),
                Some(flags) if flags != seg.flags => return None,
                _ => {}
            }
        }
    }
    // Fail closed on a W+X union (forged image): never hand the
    // shell a page plan it would map writable+executable.
    if info.flags == 0 || (info.flags & pf::W != 0 && info.flags & pf::X != 0) {
        None
    } else {
        Some(info)
    }
}

/// Number of pages the shell will map for this image, derived
/// from live valid segments (forged map bounds cannot change it).
pub fn mapped_page_count(image: &ElfImage) -> u64 {
    let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
    let mut n: u64 = 0;
    for (i, seg) in image.segments[..live]
        .iter()
        .flatten()
        .filter(|s| segment_is_valid(s))
        .enumerate()
    {
        let mut va = seg.page_start();
        while va < seg.page_end() {
            // Count a page only under its first covering segment.
            let covered_earlier = image.segments[..live]
                .iter()
                .flatten()
                .filter(|s| segment_is_valid(s))
                .take(i)
                .any(|o| va >= o.page_start() && va < o.page_end());
            if !covered_earlier {
                n += 1;
                if n * PAGE_SIZE > MAX_IMAGE_BYTES {
                    return n; // cap: forged huge segment stops here
                }
            }
            va += PAGE_SIZE;
        }
    }
    n
}

// ---- initial stack (argc/argv/envp/auxv) ----

pub mod auxv {
    pub const AT_NULL: u64 = 0;
    pub const AT_PHDR: u64 = 3;
    pub const AT_PHENT: u64 = 4;
    pub const AT_PHNUM: u64 = 5;
    pub const AT_PAGESZ: u64 = 6;
    pub const AT_ENTRY: u64 = 9;
    pub const AT_UID: u64 = 11;
    pub const AT_EUID: u64 = 12;
    pub const AT_GID: u64 = 13;
    pub const AT_EGID: u64 = 14;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackError {
    BufferTooSmall,
    ArgTooLong,
    /// Hand-built image fields (entry/phdr/phnum) or argv0 that
    /// parse() would never have produced.
    InvalidImage,
}

/// Build the initial user stack image in `buf`, which the shell maps
/// so that `buf`'s last byte is at `stack_top - 1`. Layout (SysV
/// process-entry convention, subset): strings at the top, then
/// auxv pairs, envp NULL, argv pointers + NULL, argc. Returns the
/// initial RSP virtual address (16-byte aligned, as the ABI
/// requires at process entry). One argv entry, no environment.
pub fn build_initial_stack(
    buf: &mut [u8],
    stack_top: u64,
    image: &ElfImage,
    argv0: &[u8],
) -> Result<u64, StackError> {
    if argv0.len() > 128 {
        return Err(StackError::ArgTooLong);
    }
    // Auxv values come from pub image fields: a forged entry or
    // phdr pointing into kernel space must not reach userland,
    // and an interior NUL would silently truncate argv0.
    if argv0.is_empty()
        || argv0.iter().any(|&b| b < 0x20 || b == 0x7f)
        || !(USER_VA_MIN..USER_VA_MAX).contains(&image.entry)
        || (image.phdr_vaddr != 0 && !(USER_VA_MIN..USER_VA_MAX).contains(&image.phdr_vaddr))
        || image.phnum == 0
        || image.phnum > MAX_PROGRAM_HEADERS
        || image.phent_size != 56
    {
        return Err(StackError::InvalidImage);
    }
    // Entry/AT_PHDR must name bytes this image actually maps:
    // entry inside an executable file-backed segment, phdr table
    // fully inside a file-backed segment. A forged auxv pointing
    // elsewhere in user space (stack, brk) is not an image.
    {
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        let segs = || {
            image.segments[..live]
                .iter()
                .flatten()
                .filter(|s| segment_is_valid(s))
        };
        let entry_ok = segs().any(|s| {
            s.executable()
                && image.entry >= s.vaddr
                && image.entry < s.vaddr.saturating_add(s.filesz)
        });
        let phdr_ok = image.phdr_vaddr == 0
            || segs().any(|s| {
                let table_len = (image.phnum as u64) * (image.phent_size as u64);
                image.phdr_vaddr >= s.vaddr
                    && image
                        .phdr_vaddr
                        .checked_add(table_len)
                        .is_some_and(|end| end <= s.vaddr.saturating_add(s.filesz))
            });
        if !entry_ok || !phdr_ok {
            return Err(StackError::InvalidImage);
        }
    }
    // The buffer maps below stack_top inside user space; a
    // stack_top too small (or in kernel space) would underflow
    // the RSP/argv pointer arithmetic below.
    if stack_top > USER_VA_MAX || stack_top < USER_VA_MIN.saturating_add(buf.len() as u64) {
        return Err(StackError::BufferTooSmall);
    }
    // The stack buffer must not land on image pages: writing
    // argc/argv there would overwrite text/data before entry.
    {
        let stack_lo = stack_top - buf.len() as u64;
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        if image.segments[..live]
            .iter()
            .flatten()
            .filter(|s| segment_is_valid(s))
            .any(|s| stack_lo < s.page_end() && s.page_start() < stack_top)
        {
            return Err(StackError::InvalidImage);
        }
    }
    // Strings region: argv0 + NUL at the very top. Size is
    // checked before zeroing so an error leaves buf untouched.
    let str_len = argv0.len() + 1;
    if buf.len() < str_len + 8 * 24 + 16 {
        return Err(StackError::BufferTooSmall);
    }
    for b in buf.iter_mut() {
        *b = 0;
    }
    let str_off = buf.len() - str_len;
    buf[str_off..str_off + argv0.len()].copy_from_slice(argv0);
    let argv0_va = stack_top - str_len as u64;

    // No phdr triple when phdrs are unmapped (AT_PHDR=0 invites
    // a null deref); uid/gid are nobody (65534), never root.
    let mut aux = [(0u64, 0u64); 9];
    let mut aux_len = 0usize;
    let mut push_aux = |k: u64, v: u64| {
        aux[aux_len] = (k, v);
        aux_len += 1;
    };
    if image.phdr_vaddr != 0 {
        push_aux(auxv::AT_PHDR, image.phdr_vaddr);
        push_aux(auxv::AT_PHENT, image.phent_size as u64);
        push_aux(auxv::AT_PHNUM, image.phnum as u64);
    }
    push_aux(auxv::AT_PAGESZ, PAGE_SIZE);
    push_aux(auxv::AT_ENTRY, image.entry);
    push_aux(auxv::AT_UID, 65534);
    push_aux(auxv::AT_EUID, 65534);
    push_aux(auxv::AT_GID, 65534);
    push_aux(auxv::AT_EGID, 65534);
    let aux = &aux[..aux_len];
    // Words below the strings: argc, argv0, NULL, envp NULL,
    // auxv pairs, AT_NULL pair.
    let words = 1 + 2 + 1 + aux.len() * 2 + 2;
    let mut sp_off = str_off - words * 8;
    // Align RSP to 16 in VA space: stack_top/buf geometry is
    // caller-supplied and need not be page-aligned, so aligning
    // only the offset could return a misaligned RSP.
    let rsp_va_unaligned = stack_top - (buf.len() - sp_off) as u64;
    let align_down = (rsp_va_unaligned % 16) as usize;
    sp_off -= align_down;
    let rsp_va = rsp_va_unaligned - align_down as u64;
    let mut put = |idx: usize, val: u64| {
        buf[sp_off + idx * 8..sp_off + idx * 8 + 8].copy_from_slice(&val.to_le_bytes());
    };
    put(0, 1); // argc
    put(1, argv0_va);
    put(2, 0); // argv NULL
    put(3, 0); // envp NULL
    for (i, (k, v)) in aux.iter().enumerate() {
        put(4 + i * 2, *k);
        put(5 + i * 2, *v);
    }
    put(4 + aux.len() * 2, auxv::AT_NULL);
    put(5 + aux.len() * 2, 0);
    Ok(rsp_va)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal static ELF in memory: RX text segment at
    /// 0x400000 (headers + code), RW data at 0x401000 with BSS.
    fn make_elf() -> [u8; 0x2000] {
        let mut b = [0u8; 0x2000];
        b[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        let w16 =
            |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let w32 =
            |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let w64 =
            |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        w16(&mut b, 16, 2); // ET_EXEC
        w16(&mut b, 18, 62);
        w32(&mut b, 20, 1);
        w64(&mut b, 24, 0x4000B0); // entry (past headers + phdrs)
        w64(&mut b, 32, 64); // phoff
        w16(&mut b, 52, 64);
        w16(&mut b, 54, 56);
        w16(&mut b, 56, 2);
        // PH0: RX, offset 0, vaddr 0x400000, filesz=memsz=0x100
        let p = 64;
        w32(&mut b, p, pt::LOAD);
        w32(&mut b, p + 4, pf::R | pf::X);
        w64(&mut b, p + 8, 0);
        w64(&mut b, p + 16, 0x400000);
        w64(&mut b, p + 24, 0x400000);
        w64(&mut b, p + 32, 0x100);
        w64(&mut b, p + 40, 0x100);
        w64(&mut b, p + 48, 0x1000);
        // PH1: RW, offset 0x1000, vaddr 0x401000, filesz 0x10 memsz 0x80 (BSS)
        let p = 64 + 56;
        w32(&mut b, p, pt::LOAD);
        w32(&mut b, p + 4, pf::R | pf::W);
        w64(&mut b, p + 8, 0x1000);
        w64(&mut b, p + 16, 0x401000);
        w64(&mut b, p + 24, 0x401000);
        w64(&mut b, p + 32, 0x10);
        w64(&mut b, p + 40, 0x80);
        w64(&mut b, p + 48, 0x1000);
        b[0xB0] = 0xCC; // entry byte
        b
    }

    #[test]
    fn parses_static_exec_and_plans_pages() {
        let elf = make_elf();
        let img = parse(&elf, 0).unwrap();
        assert_eq!(img.entry, 0x4000B0);
        assert_eq!(img.segment_count, 2);
        assert_eq!(img.map_start, 0x400000);
        assert_eq!(img.map_end, 0x402000);
        assert_eq!(img.phdr_vaddr, 0x400040);
        assert_eq!(mapped_page_count(&img), 2);
        let text = page_info(&img, 0x400000).unwrap();
        assert_eq!(text.flags, pf::R | pf::X);
        assert_eq!(text.copy_count, 1);
        assert_eq!(text.copies[0].unwrap().len, 0x100);
        let data = page_info(&img, 0x401000).unwrap();
        assert_eq!(data.flags, pf::R | pf::W);
        assert_eq!(data.copies[0].unwrap().file_offset, 0x1000);
        assert_eq!(data.copies[0].unwrap().len, 0x10); // rest is BSS zero
        assert!(page_info(&img, 0x402000).is_none());
    }

    #[test]
    fn rejects_hostile_headers() {
        let mut elf = make_elf();
        elf[0] = 0;
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::BadMagic);
        let mut elf = make_elf();
        elf[4] = 1;
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::Not64Bit);
        // W+X segment.
        let mut elf = make_elf();
        elf[64 + 4..64 + 8].copy_from_slice(&(pf::R | pf::W | pf::X).to_le_bytes());
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::WriteExecute);
        // filesz beyond the file.
        let mut elf = make_elf();
        elf[64 + 32..64 + 40].copy_from_slice(&0x9000u64.to_le_bytes());
        elf[64 + 40..64 + 48].copy_from_slice(&0x9000u64.to_le_bytes());
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::SegmentOutOfBounds);
        // Segment into kernel space.
        let mut elf = make_elf();
        elf[64 + 56 + 16..64 + 56 + 24].copy_from_slice(&0xFFFF_8000_0000_0000u64.to_le_bytes());
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::OutsideUserSpace);
        // Entry in the data segment.
        let mut elf = make_elf();
        elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::EntryNotExecutable);
        // PT_DYNAMIC instead of second LOAD.
        let mut elf = make_elf();
        elf[64 + 56..64 + 60].copy_from_slice(&pt::DYNAMIC.to_le_bytes());
        assert_eq!(parse(&elf, 0).unwrap_err(), ElfError::DynamicNotSupported);
        // Truncated phdr table.
        let elf = make_elf();
        assert_eq!(
            parse(&elf[..100], 0).unwrap_err(),
            ElfError::ProgramHeadersOutOfBounds
        );
        // ET_EXEC with a bias.
        assert_eq!(
            parse(&elf, 0x400000).unwrap_err(),
            ElfError::LoadBiasForExec
        );
    }

    #[test]
    fn dyn_image_loads_at_bias() {
        let mut elf = make_elf();
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
                                                          // Rebase segment vaddrs/entry to 0-based PIE layout.
        elf[24..32].copy_from_slice(&0xB0u64.to_le_bytes());
        elf[64 + 16..64 + 24].copy_from_slice(&0u64.to_le_bytes());
        elf[64 + 56 + 16..64 + 56 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        let img = parse(&elf, 0x5555_5000).unwrap();
        assert!(img.is_dyn);
        assert_eq!(img.entry, 0x5555_50B0);
        assert_eq!(img.map_start, 0x5555_5000);
        assert_eq!(
            parse(&elf, 0x1234).unwrap_err(),
            ElfError::LoadBiasNotAligned
        );
    }

    #[test]
    fn initial_stack_layout() {
        let elf = make_elf();
        let img = parse(&elf, 0).unwrap();
        let mut buf = [0xAAu8; 4096];
        let top = 0x7FFF_0000u64;
        let rsp = build_initial_stack(&mut buf, top, &img, b"init-a").unwrap();
        assert_eq!(rsp % 16, 0);
        let off = (top - rsp) as usize;
        let base = buf.len() - off;
        let word =
            |i: usize| u64::from_le_bytes(buf[base + i * 8..base + i * 8 + 8].try_into().unwrap());
        assert_eq!(word(0), 1); // argc
        let argv0 = word(1);
        assert_eq!(word(2), 0);
        assert_eq!(word(3), 0); // envp
        assert_eq!(word(4), auxv::AT_PHDR);
        assert_eq!(word(5), 0x400040);
        assert_eq!(word(8), auxv::AT_PHNUM);
        assert_eq!(word(9), 2);
        assert_eq!(word(10), auxv::AT_PAGESZ);
        assert_eq!(word(11), 4096);
        // argv0 string bytes at the top.
        let s_off = buf.len() - (top - argv0) as usize;
        assert_eq!(&buf[s_off..s_off + 7], b"init-a\0");
    }
    #[test]
    fn proof7_osabi_padding_and_eflags_refused() {
        // Foreign OSABI (FreeBSD=9), non-zero ABI version, dirty
        // e_ident padding, and non-zero e_flags (must be 0 on
        // x86-64) describe an image this loader does not run.
        for (why, off, val) in [
            ("osabi", 7usize, 9u8),
            ("abiversion", 8, 1),
            ("ident padding", 12, 1),
        ] {
            let mut b = make_elf();
            b[off] = val;
            assert!(parse(&b, 0).is_err(), "{why}");
        }
        let mut b = make_elf();
        b[48..52].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse(&b, 0).is_err(), "e_flags");
        // SysV (0) and GNU (3) remain accepted.
        let mut b = make_elf();
        b[7] = 3;
        assert!(parse(&b, 0).is_ok(), "gnu osabi");
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn page_info_many_overlapping_segments_all_copied() {
        // 8 segments file-overlapping one page: every copy must be
        // in the plan, not silently capped.
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        for i in 0..8 {
            segments[i] = Some(LoadSegment {
                vaddr: 0x400000 + (i as u64) * 0x100,
                memsz: 0x100,
                file_offset: (i as u64) * 0x100,
                filesz: 0x100,
                flags: pf::R,
            });
        }
        let img = ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 8,
            map_start: 0x400000,
            map_end: 0x401000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 8,
        };
        let info = page_info(&img, 0x400000).unwrap();
        assert_eq!(info.copy_count, 8);
        assert!(page_info(&img, u64::MAX - 100).is_none());
    }
    #[test]
    fn initial_stack_tiny_stack_top_rejected() {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        segments[0] = Some(LoadSegment {
            vaddr: 0x400000,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        });
        let img = ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: 0x400000,
            map_end: 0x401000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 1,
        };
        let mut buf = [0u8; 4096];
        assert!(build_initial_stack(&mut buf, 0x1000, &img, b"init").is_err());
        assert!(build_initial_stack(&mut buf, u64::MAX, &img, b"init").is_err());
    }
    #[test]
    fn forged_image_fields_do_not_drive_mapping() {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        // W+X kernel-space segment past the live count.
        segments[1] = Some(LoadSegment {
            vaddr: 0xFFFF_8000_0000_0000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::W | pf::X,
        });
        segments[0] = Some(LoadSegment {
            vaddr: 0x400000,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        });
        let mut img = ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: 0,
            map_end: u64::MAX & !0xFFF,
            phdr_vaddr: 0xFFFF_8000_0000_0000,
            phent_size: 56,
            phnum: 1,
        };
        assert!(page_info(&img, 0x400001).is_none()); // unaligned va
        assert_eq!(page_info(&img, 0x400000).unwrap().flags, pf::R | pf::X);
        // Forged map span: count derives from segments (1 page).
        assert_eq!(mapped_page_count(&img), 1);
        // Forged auxv entry/phdr and interior-NUL argv0 refused,
        // and a too-small buffer is left untouched on error.
        let mut buf = [0xAAu8; 4096];
        assert_eq!(
            build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init"),
            Err(StackError::InvalidImage)
        );
        img.phdr_vaddr = 0;
        assert_eq!(
            build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"in\0it"),
            Err(StackError::InvalidImage)
        );
        let mut tiny = [0xAAu8; 64];
        assert!(build_initial_stack(&mut tiny, 0x7FFF_0000, &img, b"init").is_err());
        assert!(tiny.iter().all(|&b| b == 0xAA));
        // Unaligned stack_top still yields a 16-aligned RSP.
        let rsp = build_initial_stack(&mut buf, 0x7FFF_0003, &img, b"init").unwrap();
        assert_eq!(rsp % 16, 0);
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    fn image(seg: LoadSegment, entry: u64, phdr: u64) -> ElfImage {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        segments[0] = Some(seg);
        ElfImage {
            entry,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: seg.page_start(),
            map_end: seg.page_end(),
            phdr_vaddr: phdr,
            phent_size: 56,
            phnum: 1,
        }
    }
    #[test]
    fn forged_file_offset_wrap_segment_vouches_for_nothing() {
        // file_offset+filesz wraps: shell copy slice would panic/OOB.
        let seg = LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: u64::MAX - 0xFF,
            filesz: 0x1000,
            flags: pf::R | pf::X,
        };
        let img = image(seg, 0x400000, 0);
        assert!(page_info(&img, 0x400000).is_none());
    }
    #[test]
    fn initial_stack_entry_and_phdr_must_be_in_image() {
        let seg = LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        };
        let mut buf = [0xAAu8; 4096];
        // Entry in user space but not in any executable segment.
        let img = image(seg, 0x500000, 0);
        assert_eq!(
            build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init"),
            Err(StackError::InvalidImage)
        );
        // AT_PHDR pointing outside the file-backed image (or wrapping).
        let img = image(seg, 0x400000, 0x500000);
        assert_eq!(
            build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init"),
            Err(StackError::InvalidImage)
        );
        let img = image(seg, 0x400000, USER_VA_MAX - 8);
        assert_eq!(
            build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init"),
            Err(StackError::InvalidImage)
        );
        assert!(buf.iter().all(|&b| b == 0xAA));
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    fn elf_with_second(vaddr: u64, flags: u32) -> [u8; 0x2000] {
        let mut b = [0u8; 0x2000];
        b[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        let w16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let w64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        w16(&mut b, 16, 2);
        w16(&mut b, 18, 62);
        w32(&mut b, 20, 1);
        w64(&mut b, 24, 0x4000B0);
        w64(&mut b, 32, 64);
        w16(&mut b, 52, 64);
        w16(&mut b, 54, 56);
        w16(&mut b, 56, 2);
        let p = 64;
        w32(&mut b, p, pt::LOAD);
        w32(&mut b, p + 4, pf::R | pf::X);
        w64(&mut b, p + 16, 0x400000);
        w64(&mut b, p + 32, 0x100);
        w64(&mut b, p + 40, 0x100);
        w64(&mut b, p + 48, 0x1000);
        let p = 64 + 56;
        w32(&mut b, p, pt::LOAD);
        w32(&mut b, p + 4, flags);
        w64(&mut b, p + 8, 0x1000);
        w64(&mut b, p + 16, vaddr);
        w64(&mut b, p + 32, 0x100);
        w64(&mut b, p + 40, 0x100);
        w64(&mut b, p + 48, 0x1000);
        b
    }
    #[test]
    fn overlapping_load_segments_rejected() {
        // Second RX segment overlaps the first's bytes with
        // different file content: load result would depend on
        // copy order, so the image is ambiguous, not loadable.
        assert!(parse(&elf_with_second(0x400080, pf::R | pf::X), 0).is_err());
        assert!(parse(&elf_with_second(0x400000, pf::R | pf::X), 0).is_err());
    }
    fn forged(segs: &[LoadSegment], entry: u64, phdr: u64, phnum: u16) -> ElfImage {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        for (i, s) in segs.iter().enumerate() {
            segments[i] = Some(*s);
        }
        ElfImage {
            entry,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: segs.len(),
            map_start: 0x400000,
            map_end: 0x401000,
            phdr_vaddr: phdr,
            phent_size: 56,
            phnum,
        }
    }
    #[test]
    fn forged_duplicate_segments_counted_once_and_not_copied_twice() {
        let seg = LoadSegment {
            vaddr: 0x400000,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        };
        let img = forged(&[seg, seg], 0x400000, 0, 1);
        assert_eq!(mapped_page_count(&img), 1);
        // Overlapping copies into one page: no unambiguous plan.
        assert!(page_info(&img, 0x400000).is_none());
    }
    #[test]
    fn initial_stack_phnum_zero_and_stack_overlap_rejected() {
        let seg = LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        };
        let mut buf = [0u8; 4096];
        // AT_PHDR with AT_PHNUM=0 is a table parse() never made.
        let img = forged(&[seg], 0x400000, 0x400040, 0);
        assert!(build_initial_stack(&mut buf, 0x7FFF_0000, &img, b"init").is_err());
        // Stack buffer landing on the image page would overwrite it.
        let img = forged(&[seg], 0x400000, 0, 1);
        assert!(build_initial_stack(&mut buf, 0x401000, &img, b"init").is_err());
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_phdr_and_gnu_stack_and_nonload_ranges_walked() {
        // PT_PHDR claiming a different table than the one
        // AT_PHDR would name.
        let mut elf = elf_with_second(0x401000, pf::R | pf::W);
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // phnum 3
        let p = 64 + 2 * 56;
        elf[p..p + 4].copy_from_slice(&pt::PHDR.to_le_bytes());
        elf[p + 4..p + 8].copy_from_slice(&pf::R.to_le_bytes());
        elf[p + 8..p + 16].copy_from_slice(&0x800u64.to_le_bytes()); // p_offset
        elf[p + 16..p + 24].copy_from_slice(&0x400800u64.to_le_bytes()); // p_vaddr
        elf[p + 32..p + 40].copy_from_slice(&(3 * 56u64).to_le_bytes());
        elf[p + 40..p + 48].copy_from_slice(&(3 * 56u64).to_le_bytes());
        assert!(parse(&elf, 0).is_err(), "inconsistent PT_PHDR");
        // PT_GNU_STACK requesting an executable stack: our
        // stack is always NX, so refuse rather than silently
        // run with different semantics than the image asks.
        let mut elf = elf_with_second(0x401000, pf::R | pf::W);
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());
        let p = 64 + 2 * 56;
        elf[p..p + 4].copy_from_slice(&pt::GNU_STACK.to_le_bytes());
        elf[p + 4..p + 8].copy_from_slice(&(pf::R | pf::W | pf::X).to_le_bytes());
        assert!(parse(&elf, 0).is_err(), "executable GNU_STACK");
        // Non-LOAD segment whose file range is outside the
        // image (NOTE/EH_FRAME the shell might later read).
        let mut elf = elf_with_second(0x401000, pf::R | pf::W);
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());
        let p = 64 + 2 * 56;
        elf[p..p + 4].copy_from_slice(&pt::GNU_EH_FRAME.to_le_bytes());
        elf[p + 4..p + 8].copy_from_slice(&pf::R.to_le_bytes());
        elf[p + 8..p + 16].copy_from_slice(&0x9000u64.to_le_bytes());
        elf[p + 16..p + 24].copy_from_slice(&0x400100u64.to_le_bytes());
        elf[p + 32..p + 40].copy_from_slice(&0x100u64.to_le_bytes());
        elf[p + 40..p + 48].copy_from_slice(&0x100u64.to_le_bytes());
        assert!(parse(&elf, 0).is_err(), "EH_FRAME file range outside image");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn seg(vaddr: u64, flags: u32) -> LoadSegment {
        LoadSegment {
            vaddr,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags,
        }
    }
    #[test]
    fn proof15_page_info_mixed_permissions_refused() {
        // Forged image: two segments share a page with differing
        // permissions (R vs RW, no W+X union to trip the old
        // check). parse() refuses this; page_info must not hand
        // the shell the widened union.
        let mut image = ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments: [None; MAX_LOAD_SEGMENTS],
            segment_count: 2,
            map_start: 0x400000,
            map_end: 0x401000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 2,
        };
        image.segments[0] = Some(seg(0x400000, pf::R));
        image.segments[1] = Some(seg(0x400800, pf::R | pf::W));
        assert!(
            page_info(&image, 0x400000).is_none(),
            "mixed-permission page planned"
        );
        // Agreeing permissions on a shared page still plan.
        image.segments[1] = Some(seg(0x400800, pf::R));
        assert!(
            page_info(&image, 0x400000).is_some(),
            "agreeing page refused"
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_argv0_control_chars_refused() {
        // argv0 with ESC/control bytes (only NUL was checked)
        // lands on the initial stack and in every log line
        // that echoes the program name: terminal injection
        // from a forged image name.
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        segments[0] = Some(LoadSegment {
            vaddr: 0x400000,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        });
        let image = ElfImage {
            entry: 0x4000B0,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: 0x400000,
            map_end: 0x401000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 1,
        };
        let mut buf = [0u8; 4096];
        for argv0 in [&b"prog\x1b[2J"[..], b"prog\nfake", b"prog\x7f", b""] {
            assert_eq!(
                build_initial_stack(&mut buf, 0x0000_7FFF_FFFF_0000, &image, argv0),
                Err(StackError::InvalidImage),
                "argv0 {argv0:?} accepted"
            );
        }
        assert!(build_initial_stack(&mut buf, 0x0000_7FFF_FFFF_0000, &image, b"prog").is_ok());
    }
}
