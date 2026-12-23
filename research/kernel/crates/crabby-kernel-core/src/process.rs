//! Userspace process model + syscall surface, subset: address-space
//! regions (VMAs), the saved ring-3 context, syscall numbers/ABI,
//! and the pure dispatch decision. The shell (`uefi/user_hw.rs`)
//! owns page tables, CR3 switches, the `int 0x80` gate, and I/O;
//! this module decides *whether a request is well-formed* so that
//! decision is host-tested.
//!
//! Syscall ABI (our own, deliberately small; not Linux-compatible):
//! `int 0x80`, number in RAX, args RDI/RSI/RDX, result in RAX
//! (negative errno on failure). All other registers are preserved
//! across the call — the interrupt-frame path restores them, so
//! user code may rely on it. Numbers:
//!
//! | # | name      | args                  | result              |
//! |---|-----------|-----------------------|---------------------|
//! | 0 | exit      | code                  | never returns       |
//! | 1 | write     | fd, buf, len          | bytes written       |
//! | 2 | yield     | —                     | 0                   |
//! | 3 | getpid    | —                     | pid                 |
//! | 4 | uptime    | —                     | timer ticks (100Hz) |
//! | 5 | brk       | new_break (0 = query) | current break       |
//!
//! `write` accepts fd 1/2 (serial console) only; there is no file
//! system yet, and pretending otherwise would be dishonest. Buffer
//! pointers are validated against the caller's VMAs (readable) and
//! length-capped before the shell copies a single byte; a bad
//! pointer is `-EFAULT`, never a kernel dereference of trust.
//!
//! Capability posture: deny-by-default, like the driver registry
//! and the agent API. A process gets exactly the syscalls above;
//! unknown numbers are `-ENOSYS`, and there is no ambient authority
//! (no port I/O — TSS iomap is empty; no kernel memory — identity
//! map is supervisor-only; no other process's pages — per-process
//! CR3). Future syscalls (open, IPC, spawn) arrive with a
//! capability grant design, not as ambient additions.

use crate::elf::{
    pf, segment_is_valid, ElfImage, MAX_LOAD_SEGMENTS, PAGE_SIZE, USER_VA_MAX, USER_VA_MIN,
};
use crate::x86::{SEL_USER_CODE, SEL_USER_DATA};

pub const MAX_VMAS: usize = 20;
/// User stack: 8 pages mapped under a guard page, top fixed for
/// every process (ASLR is a later rung, stated plainly).
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_FFFF_0000;
pub const USER_STACK_PAGES: u64 = 8;
/// Program break ceiling: brk may grow this far past the image end.
pub const BRK_MAX_GROWTH: u64 = 1024 * 1024;
/// Cap on one write syscall (serial console; longer writes loop).
pub const WRITE_MAX: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaKind {
    Image,
    Stack,
    Brk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vma {
    pub start: u64, // page-aligned
    pub end: u64,   // page-aligned, exclusive
    pub flags: u32, // pf::R/W/X
    pub kind: VmaKind,
}

impl Vma {
    pub fn contains_range(&self, addr: u64, len: u64) -> bool {
        match addr.checked_add(len) {
            Some(end) => addr >= self.start && end <= self.end,
            None => false,
        }
    }
}

/// The regions of one address space the kernel will vouch for.
/// Syscall pointer validation consults this list; the page tables
/// are built from the same source, and the shell additionally walks
/// the tables before copying (defense in depth — if the two ever
/// disagree, the copy does not happen).
#[derive(Debug, Clone, Copy)]
pub struct AddressSpace {
    pub vmas: [Option<Vma>; MAX_VMAS],
    pub vma_count: usize,
    pub brk_start: u64,
    pub brk_current: u64,
    pub brk_max: u64,
}

impl AddressSpace {
    /// Checked construction: `None` if any live valid segment
    /// conflicts (stack/guard overlap, W+X union) or there is no
    /// image segment — a partial space must never launch.
    pub fn from_image_checked(image: &ElfImage) -> Option<Self> {
        let space = Self::from_image(image);
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        let valid: usize = image.segments[..live]
            .iter()
            .flatten()
            .filter(|s| segment_is_valid(s))
            .count();
        let image_vmas = space
            .vmas
            .iter()
            .flatten()
            .filter(|v| v.kind == VmaKind::Image)
            .count();
        if valid == 0 || image_vmas != valid {
            return None;
        }
        Some(space)
    }

    pub fn from_image(image: &ElfImage) -> Self {
        // Derive everything from live, valid segments: pub image
        // fields (map_end, segment_count, segment flags) are not
        // trusted, or a hand-built image could vouch for kernel
        // ranges, W+X pages, or a brk heap over the stack.
        let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        let guard_start = stack_start - PAGE_SIZE;
        let mut space = AddressSpace {
            vmas: [None; MAX_VMAS],
            vma_count: 0,
            brk_start: USER_VA_MIN,
            brk_current: USER_VA_MIN,
            brk_max: USER_VA_MIN,
        };
        let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
        for seg in image.segments[..live]
            .iter()
            .flatten()
            .filter(|s| segment_is_valid(s))
        {
            let vma = Vma {
                start: seg.page_start(),
                end: seg.page_end(),
                flags: seg.flags,
                kind: VmaKind::Image,
            };
            // Skip a segment overlapping the stack/guard reservation,
            // lying entirely above the stack top (validate_range can
            // never vouch for it and it would poison brk_start past
            // the guard), or unioning with an earlier VMA into W+X
            // at page level.
            let bad_overlap = guard_start < vma.end
                || space.vmas[..space.vma_count].iter().flatten().any(|v| {
                    vma.start < v.end
                        && v.start < vma.end
                        && (v.flags | vma.flags) & pf::W != 0
                        && (v.flags | vma.flags) & pf::X != 0
                });
            if bad_overlap {
                continue;
            }
            space.brk_start = space.brk_start.max(vma.end);
            space.push(vma);
        }
        space.brk_current = space.brk_start;
        // No valid image segment means no process image: brk
        // must not invent a heap at USER_VA_MIN.
        let has_image = space.vma_count > 0;
        // Clamp: brk must never grow into the guard page, the user
        // stack, or past the user-space ceiling.
        space.brk_max = if !has_image {
            space.brk_start
        } else if space.brk_start <= guard_start {
            space
                .brk_start
                .saturating_add(BRK_MAX_GROWTH)
                .min(guard_start)
        } else {
            space.brk_start
        };
        space.push(Vma {
            start: stack_start,
            end: USER_STACK_TOP,
            flags: pf::R | pf::W,
            kind: VmaKind::Stack,
        });
        space
    }

    fn push(&mut self, vma: Vma) {
        if self.vma_count < MAX_VMAS {
            self.vmas[self.vma_count] = Some(vma);
            self.vma_count += 1;
        }
    }

    fn live_vmas(&self) -> &[Option<Vma>] {
        &self.vmas[..self.vma_count.min(MAX_VMAS)]
    }

    /// Is `[addr, addr+len)` fully inside one VMA with `need`
    /// permissions? Zero-length is allowed anywhere in user space
    /// (write of 0 bytes), matching POSIX-ish expectations.
    pub fn validate_range(&self, addr: u64, len: u64, need: u32) -> bool {
        if need == 0 || need & !(pf::R | pf::W | pf::X) != 0 {
            return false;
        }
        if len == 0 {
            return (USER_VA_MIN..USER_VA_MAX).contains(&addr) || addr == 0;
        }
        if !(USER_VA_MIN..USER_VA_MAX).contains(&addr) {
            return false;
        }
        let end = match addr.checked_add(len) {
            Some(end) if end <= USER_VA_MAX => end,
            _ => return false,
        };
        let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        let guard_start = stack_start - PAGE_SIZE;
        let brk_page_end = self
            .brk_current
            .div_ceil(PAGE_SIZE)
            .saturating_mul(PAGE_SIZE);
        let brk_ok = self.brk_invariants_ok();
        let vma_valid = |v: &Vma| {
            // Kind is part of the shape: a forged VMA relabeled
            // Image over the guard/stack/brk, or an executable
            // Stack, vouches for nothing.
            let kind_ok = match v.kind {
                VmaKind::Image => {
                    v.end <= guard_start
                        && (!brk_ok || v.end <= self.brk_start || v.start >= self.brk_max)
                }
                VmaKind::Stack => {
                    v.flags == pf::R | pf::W && v.start >= stack_start && v.end <= USER_STACK_TOP
                }
                VmaKind::Brk => {
                    brk_ok
                        && v.flags == pf::R | pf::W
                        && v.start >= self.brk_start
                        && v.end <= brk_page_end
                }
            };
            kind_ok
                && v.start < v.end
                && v.start.is_multiple_of(PAGE_SIZE)
                && v.end.is_multiple_of(PAGE_SIZE)
                && v.start >= USER_VA_MIN
                && v.end <= USER_VA_MAX
                && v.flags & !(pf::R | pf::W | pf::X) == 0
                && v.flags & pf::R != 0
                && !(v.flags & pf::W != 0 && v.flags & pf::X != 0)
        };
        // Walk coverage across adjacent VMAs; effective flags at
        // any point are the *intersection* of covering VMAs, so
        // an added forged VMA can never widen an existing region.
        let mut cursor = addr;
        while cursor < end {
            let mut effective: Option<u32> = None;
            let mut next = end;
            for v in self.live_vmas().iter().flatten().filter(|v| vma_valid(v)) {
                if cursor >= v.start && cursor < v.end {
                    effective = Some(match effective {
                        None => v.flags,
                        Some(f) => f & v.flags,
                    });
                    next = next.min(v.end);
                } else if v.start > cursor {
                    // A VMA starting inside the range narrows the
                    // effective flags from its start on; jumping
                    // straight to the covering VMA's end would
                    // skip that intersection entirely.
                    next = next.min(v.start);
                }
            }
            match effective {
                Some(f) if f & need == need => {}
                _ => return false,
            }
            cursor = next;
        }
        true
    }

    /// brk decision: returns the new break, or the current one
    /// to keep it (query, shrink below start, or grow past the
    /// ceiling — Linux brk semantics: failure returns old break).
    /// The shell maps/unmaps pages to match `brk_current` after a
    /// successful change; page granularity is the shell's concern.
    /// Are the brk fields self-consistent and inside user space?
    /// The shell checks this before syncing mappings to
    /// `brk_current`: a forged break must never drive map/unmap.
    pub fn brk_invariants_ok(&self) -> bool {
        let guard_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE - PAGE_SIZE;
        // A real image VMA must end exactly at brk_start (that is
        // how from_image derives it): an imageless/forged space
        // cannot invent a heap, and brk cannot sit in the stack.
        let anchored = self.live_vmas().iter().flatten().any(|v| {
            v.kind == VmaKind::Image
                && v.end == self.brk_start
                && v.start < v.end
                && v.start >= USER_VA_MIN
        });
        let no_overlap =
            self.live_vmas().iter().flatten().all(|v| {
                v.kind == VmaKind::Brk || v.end <= self.brk_start || v.start >= self.brk_max
            });
        // The break and its VMA must describe one heap: a
        // brk_current advanced by hand with no Brk VMA (or a
        // VMA shrunk/duplicated out from under it) is a forged
        // heap the shell must not map. The VMA may extend past
        // the current break's page (mapping rollback leaves it
        // describing the requested heap) but never past the
        // ceiling, and the ceiling itself is page-aligned as
        // from_image derives it, so page rounding a request
        // at the ceiling cannot map past it.
        let brk_page_end = self
            .brk_current
            .div_ceil(PAGE_SIZE)
            .saturating_mul(PAGE_SIZE);
        let mut brk_vma_count = 0usize;
        let mut brk_vma_shape_ok = true;
        for v in self.live_vmas().iter().flatten() {
            if v.kind == VmaKind::Brk {
                brk_vma_count += 1;
                brk_vma_shape_ok &= v.start == self.brk_start
                    && v.end >= brk_page_end
                    && v.end <= self.brk_max
                    && v.end.is_multiple_of(PAGE_SIZE)
                    && v.flags == pf::R | pf::W;
            }
        }
        let brk_vma_ok = brk_vma_count <= 1
            && brk_vma_shape_ok
            && (self.brk_current == self.brk_start || brk_vma_count == 1);
        anchored
            && no_overlap
            && brk_vma_ok
            && self.brk_max.is_multiple_of(PAGE_SIZE)
            && self.brk_start.is_multiple_of(PAGE_SIZE)
            && self.brk_start >= USER_VA_MIN
            && self.brk_start <= guard_start
            && self.brk_start <= self.brk_current
            && self.brk_current <= self.brk_max
            && self.brk_max - self.brk_start <= BRK_MAX_GROWTH
            && (self.brk_max <= guard_start || self.brk_max == self.brk_start)
    }

    pub fn brk(&mut self, requested: u64) -> u64 {
        if !self.brk_invariants_ok() {
            // 0 sentinel: dispatch turns this into EINVAL; the
            // shell must never sync mappings to a forged break.
            return 0;
        }
        if requested == 0 {
            return self.brk_current;
        }
        if requested < self.brk_start || requested > self.brk_max {
            return self.brk_current;
        }
        let page_end = requested
            .div_ceil(PAGE_SIZE)
            .saturating_mul(PAGE_SIZE)
            .min(USER_VA_MAX);
        let brk_vmas = self
            .live_vmas()
            .iter()
            .flatten()
            .filter(|v| v.kind == VmaKind::Brk)
            .count();
        if brk_vmas > 1 {
            return self.brk_current;
        }
        // No slot for the Brk VMA: advancing brk_current anyway
        // would map pages pointer validation does not vouch for.
        if brk_vmas == 0 && page_end > self.brk_start && self.vma_count >= MAX_VMAS {
            return self.brk_current;
        }
        // Growing must not create an RW heap over an existing
        // image/stack VMA (forged brk_start inside text passes
        // the field invariants but not this).
        if page_end > self.brk_start
            && self
                .live_vmas()
                .iter()
                .flatten()
                .any(|v| v.kind != VmaKind::Brk && v.start < page_end && self.brk_start < v.end)
        {
            return self.brk_current;
        }
        self.brk_current = requested;
        let live = self.vma_count.min(MAX_VMAS);
        let mut found = false;
        for v in self.vmas[..live].iter_mut().flatten() {
            if v.kind == VmaKind::Brk {
                v.start = self.brk_start;
                v.end = page_end;
                v.flags = pf::R | pf::W;
                found = true;
            }
        }
        if !found && page_end > self.brk_start {
            self.push(Vma {
                start: self.brk_start,
                end: page_end,
                flags: pf::R | pf::W,
                kind: VmaKind::Brk,
            });
        }
        self.brk_current
    }
}

/// Does any live, valid image segment page overlap the user
/// stack, its guard page, or a caller-reserved range (e.g. the
/// LAPIC/IOAPIC MMIO pages mapped UC in the process root)?
/// The shell maps image pages first and stack/MMIO pages around
/// them; a segment claiming those pages would be silently
/// overwritten (stack) or would replace the MMIO mapping with a
/// user page (timer EOI into a user frame). Refuse the image.
pub fn image_conflicts_with_reserved(image: &ElfImage, reserved: &[(u64, u64)]) -> bool {
    let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
    let guard_start = stack_start - PAGE_SIZE;
    let live = image.segment_count.min(MAX_LOAD_SEGMENTS);
    image.segments[..live]
        .iter()
        .flatten()
        .filter(|s| segment_is_valid(s))
        .any(|s| {
            let (start, end) = (s.page_start(), s.page_end());
            (start < USER_STACK_TOP && guard_start < end)
                || reserved.iter().any(|&(rstart, rend)| {
                    // An empty/inverted reserved range is a
                    // caller bug, not a range that protects
                    // nothing: fail closed and refuse the
                    // image rather than silently dropping the
                    // protection it meant to declare.
                    rstart >= rend || (start < rend && rstart < end)
                })
        })
}

// ---- saved ring-3 context ----

/// RFLAGS bits user code may have: IF is forced on (a process that
/// could clear IF could stall preemption forever), IOPL forced 0,
/// reserved bit 1 forced 1, everything else (DF, arithmetic flags)
/// preserved as the process left it.
pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_RESERVED: u64 = 1 << 1;
/// Bits user code may keep: arithmetic flags (CF/PF/AF/ZF/SF/OF)
/// and DF. Everything else — IOPL, NT, TF (single-step trap
/// loop), VM/RF, AC, ID, VIP/VIF, reserved bits — is cleared
/// rather than preserved from a possibly forged frame.
// DF (bit 10) is cleared, not preserved: SysV requires DF=0 at
// entry and kernel string ops assume it.
const RFLAGS_USER_ALLOWED: u64 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);

pub fn sanitize_user_rflags(rflags: u64) -> u64 {
    (rflags & RFLAGS_USER_ALLOWED) | RFLAGS_IF | RFLAGS_RESERVED
}

/// Full ring-3 register state, saved on every trap into the kernel
/// and restored by `iretq`. FPU/SSE state is *not* here: this rung
/// forbids user FP by policy (CR0.TS story is a later rung; the
/// init programs are integer-only and the docs say so plainly —
/// a process that executes SSE today shares kernel FP state,
/// which is a known isolation hole to close before untrusted code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct UserContext {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl UserContext {
    pub const fn zeroed() -> Self {
        UserContext {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rbp: 0,
            rbx: 0,
            rdx: 0,
            rcx: 0,
            rax: 0,
            rip: 0,
            cs: 0,
            rflags: 0,
            rsp: 0,
            ss: 0,
        }
    }

    /// Initial context for a freshly loaded image.
    pub fn for_entry(entry: u64, rsp: u64) -> Self {
        UserContext {
            rip: entry,
            cs: SEL_USER_CODE as u64,
            rflags: sanitize_user_rflags(0),
            rsp,
            ss: SEL_USER_DATA as u64,
            ..UserContext::zeroed()
        }
    }

    /// Validate before `iretq` back to ring 3. The frame lives on
    /// the kernel stack, so user code cannot forge it directly —
    /// but a kernel bug that corrupts it must fault here, in a
    /// check, instead of returning to ring 0 with user selectors
    /// or to a kernel RIP with ring-3 selectors.
    pub fn validate(&self) -> bool {
        // This model's only executable user window is the image
        // below the stack guard (stack/brk are NX), and its only
        // stack is the fixed window under USER_STACK_TOP. A RIP
        // in the stack/guard or an RSP outside the stack window
        // is unmapped-or-NX: iretq there is a fault loop, not a
        // validated context. RSP == USER_STACK_TOP (empty stack)
        // stays legal.
        let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        let guard_start = stack_start - PAGE_SIZE;
        self.cs == SEL_USER_CODE as u64
            && self.ss == SEL_USER_DATA as u64
            && self.rip >= USER_VA_MIN
            && self.rip < guard_start
            && self.rsp >= stack_start
            && self.rsp <= USER_STACK_TOP
            // Exactly the sanitized form: IF on, IOPL 0, VM/RF
            // clear, reserved bit set.
            && self.rflags == sanitize_user_rflags(self.rflags)
    }

    pub fn from_user(&self) -> bool {
        self.cs & 0b11 == 3
    }
}

// ---- syscall dispatch decision ----

pub mod sys {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const YIELD: u64 = 2;
    pub const GETPID: u64 = 3;
    pub const UPTIME: u64 = 4;
    pub const BRK: u64 = 5;
}

pub mod errno {
    pub const EFAULT: i64 = -14;
    pub const EINVAL: i64 = -22;
    pub const ENOSYS: i64 = -38;
    pub const EBADF: i64 = -9;
}

/// What the shell should do with a syscall. `Write` is pre-validated
/// (fd, range, length); the shell still page-walks before copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAction {
    Return(i64),
    Write {
        ptr: u64,
        len: u64,
    },
    Yield,
    Exit(i32),
    /// brk changed (or queried): shell syncs mappings, returns value.
    Brk(u64),
}

pub struct SyscallContext<'a> {
    pub pid: u64,
    pub ticks: u64,
    pub space: &'a mut AddressSpace,
}

/// Pure dispatch: decode + validate. I/O and scheduling side
/// effects are returned as actions for the shell to perform.
pub fn dispatch(number: u64, a0: u64, a1: u64, a2: u64, ctx: &mut SyscallContext) -> SyscallAction {
    match number {
        // Saturate, never truncate: exit(2^32) must not wrap
        // through `as i32` into Exit(0) success. Sign-extended
        // negative codes (a0 as i64 in i32 range) stay negative.
        sys::EXIT => SyscallAction::Exit(if a0 <= i32::MAX as u64 {
            a0 as i32
        } else if (a0 as i64) >= i32::MIN as i64 && (a0 as i64) < 0 {
            a0 as i64 as i32
        } else {
            i32::MAX
        }),
        sys::WRITE => {
            let (fd, ptr, len) = (a0, a1, a2);
            if fd != 1 && fd != 2 {
                return SyscallAction::Return(errno::EBADF);
            }
            if len > WRITE_MAX {
                return SyscallAction::Return(errno::EINVAL);
            }
            if !ctx.space.validate_range(ptr, len, pf::R) {
                return SyscallAction::Return(errno::EFAULT);
            }
            SyscallAction::Write { ptr, len }
        }
        sys::YIELD => SyscallAction::Yield,
        // Saturate: a forged pid/tick count above i64::MAX must
        // not wrap into a negative errno-looking result.
        sys::GETPID => {
            // pid 0 is the kernel/idle sentinel, never a user
            // process: returning it as success would hand the
            // caller a pid no waiter/scheduler entry owns.
            if ctx.pid == 0 {
                SyscallAction::Return(errno::EINVAL)
            } else {
                SyscallAction::Return(ctx.pid.min(i64::MAX as u64) as i64)
            }
        }
        sys::UPTIME => SyscallAction::Return(ctx.ticks.min(i64::MAX as u64) as i64),
        sys::BRK => {
            if ctx.space.brk_invariants_ok() {
                SyscallAction::Brk(ctx.space.brk(a0))
            } else {
                SyscallAction::Return(errno::EINVAL)
            }
        }
        _ => SyscallAction::Return(errno::ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf;

    fn image() -> elf::ElfImage {
        // Reuse the elf test layout via a tiny inline image: parse
        // is tested there; here construct directly.
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: 0x400000,
            memsz: 0x100,
            file_offset: 0,
            filesz: 0x100,
            flags: pf::R | pf::X,
        });
        segments[1] = Some(elf::LoadSegment {
            vaddr: 0x401000,
            memsz: 0x80,
            file_offset: 0x1000,
            filesz: 0x10,
            flags: pf::R | pf::W,
        });
        elf::ElfImage {
            entry: 0x400078,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 2,
            map_start: 0x400000,
            map_end: 0x402000,
            phdr_vaddr: 0x400040,
            phent_size: 56,
            phnum: 2,
        }
    }

    #[test]
    fn pointer_validation() {
        let space = AddressSpace::from_image(&image());
        assert!(space.validate_range(0x401000, 16, pf::R));
        assert!(space.validate_range(0x400000, 16, pf::R));
        assert!(!space.validate_range(0x400000, 16, pf::W)); // text not writable
        assert!(!space.validate_range(0x401000, 16, pf::X)); // data not executable
        assert!(!space.validate_range(0, 16, pf::R)); // null page
        assert!(!space.validate_range(0xFFFF_8000_0000_0000, 16, pf::R)); // kernel
        assert!(!space.validate_range(0x401FF0, 0x20, pf::R)); // runs off the page/VMA
        assert!(space.validate_range(USER_STACK_TOP - 64, 64, pf::R | pf::W));
        assert!(!space.validate_range(USER_STACK_TOP, 1, pf::R)); // above stack
        assert!(space.validate_range(0, 0, pf::R)); // zero-length write
                                                    // Overflow wraps into validity if unchecked.
        assert!(!space.validate_range(0x401000, u64::MAX, pf::R));
    }

    #[test]
    fn brk_grows_and_validates() {
        let mut space = AddressSpace::from_image(&image());
        assert_eq!(space.brk(0), 0x402000);
        assert_eq!(space.brk(0x403000), 0x403000);
        assert!(space.validate_range(0x402800, 16, pf::R | pf::W));
        // Past ceiling / below start: unchanged.
        assert_eq!(space.brk(0x402000 + BRK_MAX_GROWTH + 0x1000), 0x403000);
        assert_eq!(space.brk(0x400000), 0x403000);
        // Shrink back within range.
        assert_eq!(space.brk(0x402100), 0x402100);
    }

    #[test]
    fn dispatch_decisions() {
        let mut space = AddressSpace::from_image(&image());
        let mut ctx = SyscallContext {
            pid: 7,
            ticks: 42,
            space: &mut space,
        };
        assert_eq!(
            dispatch(sys::GETPID, 0, 0, 0, &mut ctx),
            SyscallAction::Return(7)
        );
        assert_eq!(
            dispatch(sys::UPTIME, 0, 0, 0, &mut ctx),
            SyscallAction::Return(42)
        );
        assert_eq!(
            dispatch(sys::WRITE, 1, 0x401000, 5, &mut ctx),
            SyscallAction::Write {
                ptr: 0x401000,
                len: 5
            }
        );
        assert_eq!(
            dispatch(sys::WRITE, 3, 0x401000, 5, &mut ctx),
            SyscallAction::Return(errno::EBADF)
        );
        assert_eq!(
            dispatch(sys::WRITE, 1, 0x1000, 5, &mut ctx),
            SyscallAction::Return(errno::EFAULT)
        );
        assert_eq!(
            dispatch(sys::WRITE, 1, 0x401000, WRITE_MAX + 1, &mut ctx),
            SyscallAction::Return(errno::EINVAL)
        );
        assert_eq!(
            dispatch(999, 0, 0, 0, &mut ctx),
            SyscallAction::Return(errno::ENOSYS)
        );
        assert_eq!(
            dispatch(sys::EXIT, 3, 0, 0, &mut ctx),
            SyscallAction::Exit(3)
        );
        assert_eq!(
            dispatch(sys::YIELD, 0, 0, 0, &mut ctx),
            SyscallAction::Yield
        );
    }

    #[test]
    fn context_validation() {
        let ctx = UserContext::for_entry(0x400078, USER_STACK_TOP - 64);
        assert!(ctx.validate());
        assert!(ctx.from_user());
        let mut bad = ctx;
        bad.cs = crate::x86::SEL_KERNEL_CODE as u64;
        assert!(!bad.validate());
        let mut bad = ctx;
        bad.rip = 0xFFFF_8000_0000_0000;
        assert!(!bad.validate());
        let mut bad = ctx;
        bad.rflags &= !RFLAGS_IF;
        assert!(!bad.validate());
        // sanitize forces IF on, IOPL off.
        let f = sanitize_user_rflags(0b11 << 12);
        assert!(f & RFLAGS_IF != 0 && f & (0b11 << 12) == 0);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    use crate::elf;
    fn image_at(map_end: u64) -> elf::ElfImage {
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: map_end - 0x1000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::W,
        });
        elf::ElfImage {
            entry: map_end - 0x1000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: map_end - 0x1000,
            map_end,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 1,
        }
    }
    #[test]
    fn brk_cannot_grow_into_stack_or_past_user_max() {
        // Image ends at the guard page below the stack bottom:
        // brk may not grow into the guard or stack.
        let stack_bottom = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        let guard_start = stack_bottom - PAGE_SIZE;
        let mut space = AddressSpace::from_image(&image_at(guard_start));
        assert_eq!(space.brk(stack_bottom), guard_start);
        // Image at the very top of user space: brk fields are
        // forged-shaped (past guard), so brk fails closed (0).
        let mut space = AddressSpace::from_image(&image_at(USER_VA_MAX));
        assert_eq!(space.brk(USER_VA_MAX + 0x1000), 0);
        assert!(!space.validate_range(USER_VA_MAX - 8, 16, pf::R));
    }
    #[test]
    fn rflags_vm_rf_rejected_by_validate() {
        let mut ctx = UserContext::for_entry(0x400078, USER_STACK_TOP - 64);
        ctx.rflags |= 1 << 17; // VM
        assert!(!ctx.validate());
        let mut ctx = UserContext::for_entry(0x400078, USER_STACK_TOP - 64);
        ctx.rflags &= !(1 << 1); // reserved bit clear
        assert!(!ctx.validate());
        // TF/NT/AC are cleared by sanitize, not preserved.
        let f = sanitize_user_rflags((1 << 8) | (1 << 14) | (1 << 18) | u64::MAX << 32);
        assert_eq!(f, RFLAGS_IF | RFLAGS_RESERVED);
    }
    #[test]
    fn forged_vmas_and_brk_fields_vouch_for_nothing() {
        let mut space = AddressSpace::from_image(&image_at(0x402000));
        // Stale VMA past vma_count granting a kernel-adjacent page.
        let stale = space.vma_count;
        space.vmas[stale] = Some(Vma {
            start: 0x500000,
            end: 0x501000,
            flags: pf::R | pf::W,
            kind: VmaKind::Image,
        });
        assert!(!space.validate_range(0x500000, 16, pf::R));
        assert!(!space.validate_range(0x401000, 16, 0));
        assert!(!space.validate_range(0x401000, 16, 1 << 20));
        // Forged brk ceiling into the stack: no growth.
        space.brk_max = USER_STACK_TOP;
        let cur = space.brk_current;
        assert_eq!(space.brk(cur + 0x1000), 0); // forged: fail closed
                                                // Full VMA table with no Brk VMA: brk does not advance.
        let mut space = AddressSpace::from_image(&image_at(0x402000));
        space.vma_count = MAX_VMAS;
        let cur = space.brk_current;
        assert_eq!(space.brk(cur + 0x1000), cur);
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    use crate::elf;
    fn image_at(vaddr: u64) -> elf::ElfImage {
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::X,
        });
        elf::ElfImage {
            entry: vaddr,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: vaddr,
            map_end: vaddr + 0x1000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 1,
        }
    }
    #[test]
    fn image_overlapping_stack_guard_or_mmio_is_conflict() {
        let stack_bottom = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        // Segment in the stack, in the guard page, and over the
        // LAPIC MMIO page the shell maps UC in the process root.
        assert!(image_conflicts_with_reserved(&image_at(stack_bottom), &[]));
        assert!(image_conflicts_with_reserved(
            &image_at(stack_bottom - PAGE_SIZE),
            &[]
        ));
        assert!(image_conflicts_with_reserved(
            &image_at(0xFEE0_0000),
            &[(0xFEE0_0000, 0xFEE0_1000)]
        ));
        assert!(!image_conflicts_with_reserved(
            &image_at(0x400000),
            &[(0xFEE0_0000, 0xFEE0_1000)]
        ));
    }
    #[test]
    fn forged_brk_fields_report_no_growth_and_no_query_lie() {
        let mut space = AddressSpace::from_image(&image_at(0x401000));
        space.brk_current = u64::MAX - 0xFFF;
        space.brk_max = u64::MAX - 0xFFF;
        // Query must not hand the shell a forged break to sync
        // mappings to (overflow / map-over-stack).
        assert!(space.brk(0) <= USER_STACK_TOP);
        assert!(!space.brk_invariants_ok());

        // The guard page is not brk heap: an image ending exactly
        // at the guard must not grow into it, and a forged ceiling
        // at the stack bottom is not a valid invariant state.
        let stack_bottom = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        let guard_start = stack_bottom - PAGE_SIZE;
        let mut space = AddressSpace::from_image(&image_at(guard_start - PAGE_SIZE));
        assert_eq!(space.brk_start, guard_start);
        assert_eq!(space.brk(guard_start + PAGE_SIZE), guard_start);
        space.brk_max = stack_bottom;
        assert!(!space.brk_invariants_ok());
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    use super::*;
    use crate::elf;

    fn image() -> elf::ElfImage {
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::X,
        });
        segments[1] = Some(elf::LoadSegment {
            vaddr: 0x401000,
            memsz: 0x1000,
            file_offset: 0x1000,
            filesz: 0x1000,
            flags: pf::R | pf::W,
        });
        elf::ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 2,
            map_start: 0x400000,
            map_end: 0x402000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 2,
        }
    }

    #[test]
    fn exit_code_never_truncates_to_success() {
        // exit(2^32) used to truncate through `as i32` to
        // Exit(0): a failing process reporting success.
        let mut space = AddressSpace::from_image(&image());
        let mut ctx = SyscallContext {
            pid: 1,
            ticks: 0,
            space: &mut space,
        };
        assert_eq!(
            dispatch(sys::EXIT, 0, 0, 0, &mut ctx),
            SyscallAction::Exit(0)
        );
        assert_eq!(
            dispatch(sys::EXIT, 3, 0, 0, &mut ctx),
            SyscallAction::Exit(3)
        );
        for code in [1u64 << 32, (1u64 << 32) + 5, 1u64 << 63, i64::MAX as u64] {
            match dispatch(sys::EXIT, code, 0, 0, &mut ctx) {
                SyscallAction::Exit(c) => assert_ne!(c, 0, "code {code:#x}"),
                other => panic!("expected Exit, got {other:?}"),
            }
        }
        // Sign-extended negative codes stay negative.
        assert_eq!(
            dispatch(sys::EXIT, u64::MAX, 0, 0, &mut ctx),
            SyscallAction::Exit(-1)
        );
    }

    #[test]
    fn forged_kind_vmas_vouch_for_nothing() {
        let mut space = AddressSpace::from_image(&image());
        // Forged Brk VMA over the text page: validate_range used
        // to accept any well-shaped VMA, so this granted write
        // access to R+X text through the syscall pointer check.
        let slot = space.vma_count;
        space.vmas[slot] = Some(Vma {
            start: 0x400000,
            end: 0x401000,
            flags: pf::R | pf::W,
            kind: VmaKind::Brk,
        });
        space.vma_count += 1;
        assert!(!space.validate_range(0x400000, 16, pf::W));
        // Forged executable Stack VMA over the real stack.
        let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        space.vmas[slot] = Some(Vma {
            start: stack_start,
            end: USER_STACK_TOP,
            flags: pf::R | pf::X,
            kind: VmaKind::Stack,
        });
        assert!(!space.validate_range(stack_start, 16, pf::X));
        // The real stack and a real brk heap still validate.
        assert!(space.validate_range(stack_start, 16, pf::R | pf::W));
        space.vmas[slot] = None;
        space.vma_count -= 1;
        assert_eq!(space.brk(0x403000), 0x403000);
        assert!(space.validate_range(0x402800, 16, pf::R | pf::W));
    }

    #[test]
    fn brk_growth_over_existing_vma_refused() {
        // Forged brk_start inside the text segment with a
        // self-consistent ceiling: growing would create an RW
        // Brk VMA over R+X text.
        let mut space = AddressSpace::from_image(&image());
        space.brk_start = 0x400000;
        space.brk_current = 0x400000;
        space.brk_max = 0x400000 + BRK_MAX_GROWTH;
        assert!(!space.brk_invariants_ok());
        assert_eq!(space.brk(0x401000), 0);
        assert!(!space.validate_range(0x400000, 16, pf::W));
    }

    #[test]
    fn imageless_space_has_no_brk_heap() {
        // No valid load segment: brk must not invent a heap at
        // USER_VA_MIN for a process with no image.
        let mut img = image();
        img.segment_count = 0;
        let mut space = AddressSpace::from_image(&img);
        let cur = space.brk(0);
        assert_eq!(space.brk(cur + 0x1000), cur);
        assert!(!space.validate_range(cur, 16, pf::R | pf::W));
    }

    #[test]
    fn seeded_syscall_corpus_never_panics_or_escapes() {
        let mut state = 0xFEED_FACE_1234_5678u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut space = AddressSpace::from_image(&image());
        for _ in 0..4000 {
            let number = next() % 10;
            let (a0, a1, a2) = (next(), next(), next());
            let mut ctx = SyscallContext {
                pid: next(),
                ticks: next(),
                space: &mut space,
            };
            match dispatch(number, a0, a1, a2, &mut ctx) {
                SyscallAction::Write { ptr, len } => {
                    assert!(len <= WRITE_MAX);
                    assert!(len == 0 || (USER_VA_MIN..USER_VA_MAX).contains(&ptr));
                }
                SyscallAction::Brk(v) => assert!(v <= USER_STACK_TOP),
                SyscallAction::Return(v) => {
                    if number == sys::GETPID || number == sys::UPTIME {
                        assert!(v >= 0);
                    }
                }
                _ => {}
            }
            assert!(space.brk_invariants_ok());
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    use crate::elf;

    fn image_with(segs: &[(u64, u64, u32)]) -> elf::ElfImage {
        let mut segments = [None; MAX_LOAD_SEGMENTS];
        for (i, &(vaddr, memsz, flags)) in segs.iter().enumerate() {
            segments[i] = Some(elf::LoadSegment {
                vaddr,
                memsz,
                file_offset: 0,
                filesz: 0,
                flags,
            });
        }
        elf::ElfImage {
            entry: segs[0].0,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: segs.len(),
            map_start: segs[0].0,
            map_end: segs[0].0 + segs[0].1,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: segs.len() as u16,
        }
    }

    #[test]
    fn validate_range_intersects_vma_starting_inside_range() {
        // RW [0x401000,0x403000) overlapped by R [0x402000,0x404000):
        // the second page is effectively read-only, so a 2-page
        // write range must not validate.
        let img = image_with(&[(0x401000, 0x2000, pf::R | pf::W), (0x402000, 0x2000, pf::R)]);
        let space = AddressSpace::from_image(&img);
        assert!(space.validate_range(0x401000, 0x1000, pf::W));
        assert!(!space.validate_range(0x401000, 0x2000, pf::W));
        assert!(space.validate_range(0x401000, 0x2000, pf::R));
    }

    #[test]
    fn checked_image_above_stack_is_rejected() {
        // A segment entirely above USER_STACK_TOP cannot be vouched
        // for by validate_range and poisons brk; checked
        // construction must refuse it, alone or mixed.
        let hi = USER_STACK_TOP + 0x1000;
        let img = image_with(&[(hi, 0x1000, pf::R | pf::X)]);
        assert!(AddressSpace::from_image_checked(&img).is_none());
        let mixed = image_with(&[(0x401000, 0x1000, pf::R | pf::X), (hi, 0x1000, pf::R)]);
        assert!(AddressSpace::from_image_checked(&mixed).is_none());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_context_rip_rsp_must_be_in_mapped_windows() {
        let ctx = UserContext::for_entry(0x400078, USER_STACK_TOP - 64);
        assert!(ctx.validate());
        // RIP in the stack / guard / above the stack is NX or
        // unmapped in this model: iretq there is a fault loop,
        // not a validated context.
        for rip in [USER_STACK_TOP - 64, USER_STACK_TOP, USER_STACK_TOP + 0x1000] {
            let mut bad = ctx;
            bad.rip = rip;
            assert!(!bad.validate(), "rip {rip:#x}");
        }
        // RSP in the guard page, in text, or above the stack top.
        let stack_start = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
        for rsp in [stack_start - 8, 0x401000, USER_STACK_TOP + 0x1000] {
            let mut bad = ctx;
            bad.rsp = rsp;
            assert!(!bad.validate(), "rsp {rsp:#x}");
        }
        // Exactly the stack top (empty stack) stays legal.
        let mut ok = ctx;
        ok.rsp = USER_STACK_TOP;
        assert!(ok.validate());
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;
    use crate::elf;

    #[test]
    fn proof12_inverted_reserved_range_fails_closed() {
        // A reserved range with start >= end (caller typo) was
        // silently ignored, so an image over the MMIO page it
        // meant to protect reported no conflict.
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: 0xFEE0_0000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::W,
        });
        let img = elf::ElfImage {
            entry: 0xFEE0_0000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 1,
            map_start: 0xFEE0_0000,
            map_end: 0xFEE0_1000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 1,
        };
        assert!(image_conflicts_with_reserved(
            &img,
            &[(0xFEE0_1000, 0xFEE0_0000)]
        ));
        assert!(!image_conflicts_with_reserved(&img, &[]));
    }

    #[test]
    fn proof12_getpid_zero_is_not_a_pid() {
        // pid 0 is the kernel/idle sentinel everywhere else in
        // the model; dispatch returned it as a successful pid.
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::X,
        });
        let img = elf::ElfImage {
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
        let mut space = AddressSpace::from_image(&img);
        let mut ctx = SyscallContext {
            pid: 0,
            ticks: 0,
            space: &mut space,
        };
        assert_eq!(
            dispatch(sys::GETPID, 0, 0, 0, &mut ctx),
            SyscallAction::Return(errno::EINVAL)
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    use crate::elf;

    fn image() -> elf::ElfImage {
        let mut segments = [None; elf::MAX_LOAD_SEGMENTS];
        segments[0] = Some(elf::LoadSegment {
            vaddr: 0x400000,
            memsz: 0x1000,
            file_offset: 0,
            filesz: 0x1000,
            flags: pf::R | pf::X,
        });
        segments[1] = Some(elf::LoadSegment {
            vaddr: 0x401000,
            memsz: 0x1000,
            file_offset: 0x1000,
            filesz: 0x1000,
            flags: pf::R | pf::W,
        });
        elf::ElfImage {
            entry: 0x400000,
            is_dyn: false,
            load_bias: 0,
            segments,
            segment_count: 2,
            map_start: 0x400000,
            map_end: 0x402000,
            phdr_vaddr: 0,
            phent_size: 56,
            phnum: 2,
        }
    }

    #[test]
    fn forged_brk_current_without_matching_vma_fails_closed() {
        // Break advanced by hand with no Brk VMA describing the
        // heap: query/sync must not treat it as a real heap.
        let mut space = AddressSpace::from_image(&image());
        space.brk_current = space.brk_start + 0x1000;
        assert!(!space.brk_invariants_ok());
        assert_eq!(space.brk(0), 0);
        assert!(!space.validate_range(space.brk_start, 16, pf::R | pf::W));

        // Legit growth, then the Brk VMA is shrunk out from
        // under the break: fields no longer describe one heap.
        let mut space = AddressSpace::from_image(&image());
        assert_eq!(space.brk(0x403000), 0x403000);
        assert!(space.brk_invariants_ok());
        for v in space.vmas.iter_mut().flatten() {
            if v.kind == VmaKind::Brk {
                v.end = v.start;
            }
        }
        assert!(!space.brk_invariants_ok());
        assert_eq!(space.brk(0), 0);

        // A second Brk VMA is two heaps claiming one break.
        let mut space = AddressSpace::from_image(&image());
        assert_eq!(space.brk(0x403000), 0x403000);
        let slot = space.vma_count;
        space.vmas[slot] = Some(Vma {
            start: 0x402000,
            end: 0x403000,
            flags: pf::R | pf::W,
            kind: VmaKind::Brk,
        });
        space.vma_count += 1;
        assert!(!space.brk_invariants_ok());
        assert_eq!(space.brk(0), 0);
    }

    #[test]
    fn unaligned_brk_ceiling_fails_closed() {
        // from_image derives a page-aligned ceiling; an
        // unaligned one lets page rounding map past the
        // declared ceiling (into whatever follows it).
        let mut space = AddressSpace::from_image(&image());
        space.brk_max = space.brk_start + 0x801;
        assert!(!space.brk_invariants_ok());
        assert_eq!(space.brk(space.brk_start + 0x801), 0);
    }
}
