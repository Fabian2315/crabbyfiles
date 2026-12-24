//! Boot information handed from the UEFI stage to `kernel_main`.
//!
//! In this prototype the bootloader and kernel are one unified UEFI
//! image, so the handoff is a plain struct passed by value. The struct
//! is nevertheless `#[repr(C)]`, versioned, and magic-checked, because
//! the next step (separate kernel ELF loaded by the bootloader, see
//! README "Roadmap") turns this into a real ABI across images, at
//! which point layout stability starts to matter.

/// "CRAB" in little-endian ASCII, plus a format tag in the high bytes.
pub const BOOT_INFO_MAGIC: u64 = 0x4352_4142_4b45_524e; // "CRABKERN"
pub const BOOT_INFO_VERSION: u32 = 1;
/// Physical addresses are 52-bit at most (paging::ADDR_MASK);
/// a handoff range ending past this names no mappable memory.
const PHYS_LIMIT: u64 = 1 << 52;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct FramebufferInfo {
    /// Physical address of the linear framebuffer (GOP FrameBufferBase).
    pub base: u64,
    /// Total framebuffer size in bytes (GOP FrameBufferSize).
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    /// Pixels per scan line (may exceed `width`).
    pub stride_pixels: u32,
    /// GOP pixel format: 0 = RGBX, 1 = BGRX, 2 = bitmask, 3 = BltOnly.
    /// Only 0 and 1 are supported by the console; see console::PixelFormat.
    pub pixel_format: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub _reserved0: u32,
    /// `None`-equivalent when `framebuffer_present == 0` (BltOnly GOP or
    /// no GOP at all: serial-only boot). Kept as flag + struct rather
    /// than `Option` so the layout is a stable C ABI.
    pub framebuffer_present: u32,
    pub _reserved1: u32,
    pub framebuffer: FramebufferInfo,
    /// Physical address of the final UEFI memory map buffer (the one
    /// whose map key was accepted by ExitBootServices).
    pub memory_map_addr: u64,
    pub memory_map_size: u64,
    pub memory_descriptor_size: u64,
    pub memory_descriptor_version: u32,
    pub _reserved2: u32,
    /// Physical address of the ACPI RSDP, or 0 if firmware gave none.
    pub rsdp_addr: u64,
    /// Physical address of UEFI Runtime Services, for later use
    /// (reset, variables, time). Not called by this prototype after
    /// ExitBootServices; recorded so the field exists in the ABI.
    pub runtime_services_addr: u64,
}

// Pin the repr(C) ABI: a field reorder/resize must break the
// build here, not silently corrupt the bootloader handoff.
const _: () = {
    assert!(core::mem::size_of::<FramebufferInfo>() == 32);
    assert!(core::mem::offset_of!(FramebufferInfo, width) == 16);
    assert!(core::mem::size_of::<BootInfo>() == 104);
    assert!(core::mem::offset_of!(BootInfo, framebuffer) == 24);
    assert!(core::mem::offset_of!(BootInfo, memory_map_addr) == 56);
    assert!(core::mem::offset_of!(BootInfo, rsdp_addr) == 88);
    assert!(core::mem::offset_of!(BootInfo, runtime_services_addr) == 96);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootInfoError {
    BadMagic,
    UnsupportedVersion(u32),
    /// Framebuffer claimed present but geometry is impossible.
    BadFramebuffer,
    /// Memory map descriptor size smaller than the known descriptor.
    BadMemoryMap,
    /// RSDP / runtime-services pointer is misaligned for the
    /// structure it claims to point at.
    BadPointer,
}

impl BootInfo {
    pub fn new() -> Self {
        BootInfo {
            magic: BOOT_INFO_MAGIC,
            version: BOOT_INFO_VERSION,
            _reserved0: 0,
            framebuffer_present: 0,
            _reserved1: 0,
            framebuffer: FramebufferInfo {
                base: 0,
                size_bytes: 0,
                width: 0,
                height: 0,
                stride_pixels: 0,
                pixel_format: 0,
            },
            memory_map_addr: 0,
            memory_map_size: 0,
            memory_descriptor_size: 0,
            memory_descriptor_version: 0,
            _reserved2: 0,
            rsdp_addr: 0,
            runtime_services_addr: 0,
        }
    }

    pub fn validate(&self) -> Result<(), BootInfoError> {
        if self.magic != BOOT_INFO_MAGIC {
            return Err(BootInfoError::BadMagic);
        }
        if self.version != BOOT_INFO_VERSION {
            return Err(BootInfoError::UnsupportedVersion(self.version));
        }
        // Reserved fields are part of the ABI: nonzero means a
        // different (forged/future) layout than we parse.
        if self._reserved0 != 0 || self._reserved1 != 0 || self._reserved2 != 0 {
            return Err(BootInfoError::BadMagic);
        }
        if self.framebuffer_present > 1 {
            return Err(BootInfoError::BadFramebuffer);
        }
        // Absent means zeroed: a nonzero geometry beside
        // present=0 is a forged handoff a later reader could
        // mistake for a real framebuffer.
        if self.framebuffer_present == 0
            && self.framebuffer
                != (FramebufferInfo {
                    base: 0,
                    size_bytes: 0,
                    width: 0,
                    height: 0,
                    stride_pixels: 0,
                    pixel_format: 0,
                })
        {
            return Err(BootInfoError::BadFramebuffer);
        }
        if self.framebuffer_present != 0 {
            let fb = &self.framebuffer;
            // stride * height * 4 must fit inside the reported size,
            // computed in u64 with checked math: firmware is trusted
            // but not infallible, and a bad geometry here would turn
            // into wild writes in the console.
            let need = (fb.stride_pixels as u64)
                .checked_mul(fb.height as u64)
                .and_then(|px| px.checked_mul(4));
            let ok = fb.base >= 0x10_0000
                // GOP framebuffers are device MMIO, never the
                // low 1 MiB (IVT/BDA/legacy ROM): a base there
                // has the console writing over low memory.
                // Pixel writes are u32: a misaligned base or a
                // base+size wrapping past 2^64 turns the console
                // slice construction into wild memory.
                && fb.base % 4 == 0
                && fb
                    .base
                    .checked_add(fb.size_bytes)
                    .is_some_and(|end| end <= PHYS_LIMIT)
                && fb.width > 0
                && fb.height > 0
                // Dimension/size caps: a 1x1 framebuffer claiming
                // hundreds of GiB must not size the identity map.
                && fb.width <= 16384
                && fb.height <= 16384
                && fb.stride_pixels <= 32768
                && fb.size_bytes <= 1024 * 1024 * 1024
                && fb.stride_pixels >= fb.width
                && fb.pixel_format <= 1
                && matches!(need, Some(n) if n <= fb.size_bytes);
            if !ok {
                return Err(BootInfoError::BadFramebuffer);
            }
        }
        // UEFI memory descriptor v1 is 40 bytes; descriptor size may
        // be larger (future fields) but never smaller.
        if self.memory_map_addr == 0
            // Descriptors carry u64 fields; the buffer the
            // bootloader allocated is 8-byte aligned, so a
            // misaligned address is a corrupt handoff.
            || self.memory_map_addr % 8 != 0
            // efi_main grows the map buffer to at most 256 KiB; a
            // larger claimed map slices past that allocation.
            || self.memory_map_size > 256 * 1024
            || self.memory_descriptor_size < 40
            || self.memory_descriptor_size > 1024
            // Descriptors carry u64 fields at fixed offsets; a
            // non-8-multiple stride is corrupt, not extensible.
            || self.memory_descriptor_size % 8 != 0
            || self.memory_map_size < self.memory_descriptor_size
            // Only descriptor version 1 is understood; a forged
            // version would be parsed with v1 offsets anyway.
            || self.memory_descriptor_version != 1
            // A partial trailing descriptor is not a descriptor.
            || self.memory_map_size % self.memory_descriptor_size != 0
            || self
                .memory_map_addr
                .checked_add(self.memory_map_size)
                .is_none_or(|end| end > PHYS_LIMIT)
        {
            return Err(BootInfoError::BadMemoryMap);
        }
        // 0 means "firmware gave none" for both; a nonzero RSDP
        // is a 16-byte-aligned ACPI structure and Runtime
        // Services is a pointer table, so anything else is a
        // forged/corrupt pointer the kernel must not dereference.
        if self.rsdp_addr % 16 != 0 || self.runtime_services_addr % 8 != 0 {
            return Err(BootInfoError::BadPointer);
        }
        // Runtime Services is a firmware table in high memory,
        // never in the low 1 MiB; and neither pointer may wrap.
        // The table is a 24-byte header plus fourteen function
        // pointers (136 bytes); the tail pointers
        // (ResetSystem, QueryVariableInfo) are as much part of
        // it as the head.
        const RUNTIME_SERVICES_BYTES: u64 = 136;
        if (self.runtime_services_addr != 0 && self.runtime_services_addr < 0x10_0000)
            || (self.rsdp_addr != 0
                && self
                    .rsdp_addr
                    .checked_add(36)
                    .is_none_or(|end| end > PHYS_LIMIT))
            || (self.runtime_services_addr != 0
                && self
                    .runtime_services_addr
                    .checked_add(RUNTIME_SERVICES_BYTES)
                    .is_none_or(|end| end > PHYS_LIMIT))
        {
            return Err(BootInfoError::BadPointer);
        }
        // Handoff ranges must not overlap: console writes into
        // a framebuffer that aliases the memory map (or the
        // RSDP/runtime table) would corrupt what the kernel is
        // about to walk. Sizes: RSDP is 20/36 bytes, the runtime
        // services table is 136 bytes (see above).
        let mut ranges = [(0u64, 0u64); 4];
        let mut n = 0;
        if self.framebuffer_present != 0 {
            ranges[n] = (
                self.framebuffer.base,
                self.framebuffer.base + self.framebuffer.size_bytes,
            );
            n += 1;
        }
        ranges[n] = (
            self.memory_map_addr,
            self.memory_map_addr + self.memory_map_size,
        );
        n += 1;
        if self.rsdp_addr != 0 {
            ranges[n] = (self.rsdp_addr, self.rsdp_addr + 36);
            n += 1;
        }
        if self.runtime_services_addr != 0 {
            ranges[n] = (
                self.runtime_services_addr,
                self.runtime_services_addr + RUNTIME_SERVICES_BYTES,
            );
            n += 1;
        }
        for i in 0..n {
            for j in i + 1..n {
                if ranges[i].0 < ranges[j].1 && ranges[j].0 < ranges[i].1 {
                    return Err(BootInfoError::BadPointer);
                }
            }
        }
        Ok(())
    }
}

impl Default for BootInfo {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x1000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }

    #[test]
    fn valid_serial_only_boot_info() {
        assert_eq!(valid().validate(), Ok(()));
    }

    #[test]
    fn bad_magic_and_version_rejected() {
        let mut b = valid();
        b.magic = 0;
        assert_eq!(b.validate(), Err(BootInfoError::BadMagic));
        let mut b = valid();
        b.version = 99;
        assert_eq!(b.validate(), Err(BootInfoError::UnsupportedVersion(99)));
    }

    #[test]
    fn framebuffer_geometry_checked() {
        let mut b = valid();
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: 0x8000_0000,
            size_bytes: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            stride_pixels: 1024,
            pixel_format: 1,
        };
        assert_eq!(b.validate(), Ok(()));

        // Stride smaller than width.
        b.framebuffer.stride_pixels = 512;
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
        // Size too small for geometry.
        b.framebuffer.stride_pixels = 1024;
        b.framebuffer.size_bytes = 1024;
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
        // BltOnly format must not be claimed as a linear framebuffer.
        b.framebuffer.size_bytes = 1024 * 768 * 4;
        b.framebuffer.pixel_format = 3;
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
    }

    #[test]
    fn memory_map_shape_checked() {
        let mut b = valid();
        b.memory_descriptor_size = 32;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        let mut b = valid();
        b.memory_map_addr = 0;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        // Forged descriptor version / partial descriptor / wrap.
        let mut b = valid();
        b.memory_descriptor_version = 99;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        let mut b = valid();
        b.memory_map_size += 8;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        let mut b = valid();
        b.memory_map_addr = u64::MAX - 39;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        // Framebuffer base+size wrapping, and misaligned base.
        let mut b = valid();
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: u64::MAX - 3,
            size_bytes: 16,
            width: 1,
            height: 1,
            stride_pixels: 1,
            pixel_format: 1,
        };
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
        b.framebuffer.base = 0x8000_0001;
        b.framebuffer.size_bytes = 4096;
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x1000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }
    #[test]
    fn reserved_and_present_flag_forgery_rejected() {
        let mut b = valid();
        b._reserved0 = 1;
        assert!(b.validate().is_err());
        let mut b = valid();
        b.framebuffer_present = 2;
        assert!(b.validate().is_err());
        // Map larger than the 256 KiB buffer efi_main grows to:
        // kernel_main would slice past the allocation.
        let mut b = valid();
        b.memory_map_size = 40 * 30000;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        // Absurd descriptor stride.
        let mut b = valid();
        b.memory_descriptor_size = 8192;
        b.memory_map_size = 8192;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    use super::*;
    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x1000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }
    #[test]
    fn pointer_alignment_forgery_rejected() {
        // The memory-map buffer is walked as u64-field
        // descriptors, the RSDP is a 16-byte-aligned ACPI
        // structure, and Runtime Services is a pointer table:
        // a misaligned address for any of them is a forged or
        // corrupt handoff, not a table to dereference.
        let mut b = valid();
        b.memory_map_addr = 0x1001;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        let mut b = valid();
        b.rsdp_addr = 0xE_0001;
        assert!(b.validate().is_err());
        let mut b = valid();
        b.rsdp_addr = 0xE_0010;
        assert_eq!(b.validate(), Ok(()));
        let mut b = valid();
        b.runtime_services_addr = 0x7F00_0004;
        assert!(b.validate().is_err());
        let mut b = valid();
        b.runtime_services_addr = 0x7F00_0000;
        assert_eq!(b.validate(), Ok(()));
    }

    #[test]
    fn seeded_bootinfo_mutations_never_panic() {
        let mut state = 0x0BAD_5EED_0BAD_5EEDu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4000 {
            let mut b = valid();
            // Randomize one or two fields from hostile values.
            let vals = [0, 1, 2, 40, 4096, 64 * 1024, u64::MAX, u64::MAX - 3, next()];
            for _ in 0..2 {
                let v = vals[(next() as usize) % vals.len()];
                match next() % 12 {
                    0 => b.magic = v,
                    1 => b.version = v as u32,
                    2 => b.framebuffer_present = v as u32,
                    3 => b.framebuffer.base = v,
                    4 => b.framebuffer.size_bytes = v,
                    5 => b.framebuffer.width = v as u32,
                    6 => b.framebuffer.height = v as u32,
                    7 => b.framebuffer.stride_pixels = v as u32,
                    8 => b.framebuffer.pixel_format = v as u32,
                    9 => b.memory_map_addr = v,
                    10 => b.memory_map_size = v,
                    _ => b.memory_descriptor_size = v,
                }
            }
            if b.validate().is_ok() {
                // Anything accepted must satisfy the geometry the
                // console slice construction relies on.
                if b.framebuffer_present != 0 {
                    let fb = &b.framebuffer;
                    let need = (fb.stride_pixels as u64) * (fb.height as u64) * 4;
                    assert!(need <= fb.size_bytes);
                    assert!(fb.base.checked_add(fb.size_bytes).is_some());
                }
                assert!(b.memory_map_size <= 256 * 1024);
                assert_eq!(b.memory_map_size % b.memory_descriptor_size, 0);
            }
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x10_0000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }
    fn with_fb() -> BootInfo {
        let mut b = valid();
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: 0x8000_0000,
            size_bytes: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            stride_pixels: 1024,
            pixel_format: 1,
        };
        b
    }
    #[test]
    fn proof9_absent_framebuffer_must_be_zeroed() {
        let mut b = valid();
        b.framebuffer.base = 0x8000_0000;
        assert!(b.validate().is_err());
        let mut b = valid();
        b.framebuffer.width = 1024;
        assert!(b.validate().is_err());
    }
    #[test]
    fn proof9_handoff_ranges_must_not_overlap() {
        // Framebuffer over the memory map: console writes would
        // corrupt the map the kernel is about to walk.
        let mut b = with_fb();
        b.framebuffer.base = b.memory_map_addr;
        assert!(b.validate().is_err());
        // RSDP inside the memory map / framebuffer.
        let mut b = valid();
        b.rsdp_addr = b.memory_map_addr;
        assert!(b.validate().is_err());
        let mut b = with_fb();
        b.rsdp_addr = b.framebuffer.base;
        assert!(b.validate().is_err());
        // Runtime services inside the memory map, or in low
        // memory where no runtime table lives.
        let mut b = valid();
        b.runtime_services_addr = b.memory_map_addr;
        assert!(b.validate().is_err());
        let mut b = valid();
        b.runtime_services_addr = 0x8000;
        assert!(b.validate().is_err());
        // Non-8-multiple descriptor stride: descriptors carry
        // u64 fields at fixed offsets; a 41-byte stride is a
        // corrupt handoff, not a future extension.
        let mut b = valid();
        b.memory_descriptor_size = 41;
        b.memory_map_size = 41 * 16;
        assert!(b.validate().is_err());
        assert_eq!(with_fb().validate(), Ok(()));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x10_0000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }
    #[test]
    fn proof14_runtime_services_full_table_must_not_overlap() {
        // EFI_RUNTIME_SERVICES is a 24-byte header plus fourteen
        // function pointers: 136 bytes, not 64. A framebuffer or
        // memory map aliasing its tail (ResetSystem /
        // QueryVariableInfo pointers) corrupts the table the
        // kernel later calls through.
        let mut b = valid();
        b.runtime_services_addr = 0x7F00_0000;
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: 0x7F00_0000 + 64,
            size_bytes: 4096,
            width: 1,
            height: 1,
            stride_pixels: 1,
            pixel_format: 1,
        };
        assert_eq!(
            b.validate(),
            Err(BootInfoError::BadPointer),
            "fb over runtime tail"
        );
        let mut b = valid();
        b.runtime_services_addr = 0x7F00_0000;
        b.memory_map_addr = 0x7F00_0000 + 64;
        assert_eq!(
            b.validate(),
            Err(BootInfoError::BadPointer),
            "map over runtime tail"
        );
        // A runtime table whose tail wraps past 2^64.
        let mut b = valid();
        b.runtime_services_addr = u64::MAX - 127;
        assert_eq!(
            b.validate(),
            Err(BootInfoError::BadPointer),
            "runtime tail wraps"
        );
        // Clear of the full table still validates.
        let mut b = valid();
        b.runtime_services_addr = 0x7F00_0000;
        b.memory_map_addr = 0x7F00_0000 + 136;
        assert_eq!(b.validate(), Ok(()));
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_framebuffer_must_not_alias_low_memory() {
        // GOP framebuffers are device MMIO, never the low 1 MiB:
        // a base there has the console writing over the IVT/BDA
        // and legacy ROM area instead of a display.
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x10_0000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: 0x1000,
            size_bytes: 4096,
            width: 1,
            height: 1,
            stride_pixels: 1,
            pixel_format: 1,
        };
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
        b.framebuffer.base = 0x8000_0000;
        assert_eq!(b.validate(), Ok(()));
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    fn valid() -> BootInfo {
        let mut b = BootInfo::new();
        b.memory_map_addr = 0x10_0000;
        b.memory_map_size = 40 * 16;
        b.memory_descriptor_size = 40;
        b.memory_descriptor_version = 1;
        b
    }
    #[test]
    fn proof89_physical_addresses_beyond_52_bits_refused() {
        // Paging masks physical addresses to 52 bits
        // (paging::ADDR_MASK); a handoff pointer at or past
        // 2^52 names no physical table/framebuffer the kernel
        // can map, however aligned and non-wrapping it is.
        let mut b = valid();
        b.framebuffer_present = 1;
        b.framebuffer = FramebufferInfo {
            base: 1 << 52,
            size_bytes: 4096,
            width: 1,
            height: 1,
            stride_pixels: 1,
            pixel_format: 1,
        };
        assert_eq!(b.validate(), Err(BootInfoError::BadFramebuffer));
        let mut b = valid();
        b.memory_map_addr = 1 << 52;
        assert_eq!(b.validate(), Err(BootInfoError::BadMemoryMap));
        let mut b = valid();
        b.rsdp_addr = 1 << 52;
        assert_eq!(b.validate(), Err(BootInfoError::BadPointer));
        let mut b = valid();
        b.runtime_services_addr = 1 << 52;
        assert_eq!(b.validate(), Err(BootInfoError::BadPointer));
        // Just inside the physical limit still validates.
        let mut b = valid();
        b.rsdp_addr = (1 << 52) - 48;
        assert_eq!(b.validate(), Ok(()));
    }
}
