//! Userspace shell: per-process page tables, ELF loading into
//! frames, ring-3 entry, `int 0x80` syscall handling, timer
//! preemption, and fault-kill. Policy/validation is host-tested
//! core code (`elf`, `process`, `sched`, `paging`); this file is
//! the hardware part: CR3 switches, frame copies, serial I/O.
//!
//! Design decisions for this rung (full rationale docs/USERSPACE.md):
//! * Per-process CR3. Each root is a fresh identity map
//!   (supervisor-only, so kernel code/data/MMIO keep their
//!   addresses in every process) + the shared kernel/IST stacks
//!   mapped high + this process's W^X user pages. Same user VA in
//!   two processes is different frames; neither can name the
//!   other's memory or the kernel's.
//! * One shared kernel stack (TSS RSP0 never changes). Traps from
//!   ring 3 land on it via the TSS; the frame is copied into the
//!   outgoing process's saved context and the incoming context is
//!   copied over the frame, then the stub `iretq`s. Safe because
//!   syscalls never block and the kernel is never preempted —
//!   preemption is ring3 -> ring3 (or ring3 -> idle) only. A
//!   blocking syscall or kernel preemption needs per-task kernel
//!   stacks; that is the next rung, stated plainly.
//! * Frames come from a fixed 1 MiB pool carved out in stage 1
//!   (bump allocation, zeroed on alloc). No reclaim on exit yet:
//!   exited processes' frames stay accounted in the pool until the
//!   test ends. A buddy allocator with freeing replaces this.
//! * FPU/SSE state is not saved per process. The init programs are
//!   integer-only; a process using SSE today shares FP state with
//!   the kernel and other processes. Known isolation hole, closed
//!   by the XSAVE rung before untrusted code runs.

use core::fmt::Write as _;

use crabby_kernel_core::elf::{self, pf, ElfImage};
use crabby_kernel_core::paging::{self as pg, TableStore};
use crabby_kernel_core::process::{
    self, AddressSpace, SyscallAction, SyscallContext, UserContext, USER_STACK_PAGES,
    USER_STACK_TOP,
};
use crabby_kernel_core::sched::{Scheduler, TaskId, PRIORITY_IDLE};
use crabby_kernel_core::x86::exception_name;

use super::{cpu, Serial};

const MAX_PROCS: usize = 4; // sched ids 1..=3 used; 0 is idle
/// Idle is the first spawn: slot 0, generation 1.
const IDLE_ID: TaskId = TaskId::from_raw_parts(0, 1);

static INIT_A: &[u8] = include_bytes!("../../user/init-a.elf");
static INIT_B: &[u8] = include_bytes!("../../user/init-b.elf");
static ROGUE: &[u8] = include_bytes!("../../user/rogue.elf");

pub struct UserTestConfig {
    pub pool_base: u64,
    pub pool_pages: u64,
    pub identity_gib: u64,
    pub kernel_stack_phys: u64,
    pub df_stack_phys: u64,
    pub nmi_stack_phys: u64,
    pub lapic_addr: u64,
    pub ioapic_addr: u64,
    /// Identity-mapped ranges the kernel touches under a
    /// process CR3 (pool, heap, stacks, framebuffer, ECAM/BAR
    /// windows): an image/brk page claiming one would shadow
    /// the kernel's own mapping with a user frame.
    pub reserved: [(u64, u64); 8],
    pub reserved_count: usize,
}

#[derive(Clone, Copy)]
struct Proc {
    name: &'static str,
    root_phys: u64,
    space: AddressSpace,
    ctx: UserContext,
    brk_mapped_end: u64,
    reserved: [(u64, u64); 10],
    reserved_count: usize,
    exit_code: Option<i32>,
    killed_by: Option<u8>,
    writes: u64,
    syscalls: u64,
}

static mut PROCS: [Option<Proc>; MAX_PROCS] = [None; MAX_PROCS];
static mut SCHED: Scheduler<8> = Scheduler::new();
static mut ACTIVE: bool = false;
static mut KERNEL_CR3: u64 = 0;
static mut SAVED_KERNEL_RSP: u64 = 0;
static mut DEADLINE_TICK: u64 = 0;
static mut TIMED_OUT: bool = false;
static mut PREEMPTIONS: u64 = 0;
static mut SWITCHES: u64 = 0;
static mut POOL_NEXT: u64 = 0;
static mut POOL_END: u64 = 0;
static mut POOL_USED: u64 = 0;
static mut SMAP_ON: bool = false;

fn sched() -> &'static mut Scheduler<8> {
    unsafe { &mut *core::ptr::addr_of_mut!(SCHED) }
}

fn pool_alloc_frame() -> Option<u64> {
    unsafe {
        let next = *core::ptr::addr_of!(POOL_NEXT);
        if next + pg::PAGE_SIZE > *core::ptr::addr_of!(POOL_END) {
            return None;
        }
        *core::ptr::addr_of_mut!(POOL_NEXT) = next + pg::PAGE_SIZE;
        *core::ptr::addr_of_mut!(POOL_USED) += 1;
        core::ptr::write_bytes(next as *mut u8, 0, pg::PAGE_SIZE as usize);
        Some(next)
    }
}

struct PoolStore;
impl TableStore for PoolStore {
    fn alloc_table(&mut self) -> Option<u64> {
        pool_alloc_frame()
    }
    fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
        unsafe { &mut *(phys as *mut [u64; 512]) }
    }
    fn table(&self, phys: u64) -> &[u64; 512] {
        unsafe { &*(phys as *const [u64; 512]) }
    }
}

// ---- enter/leave ring 3 (stage-2 context save/restore) ----

core::arch::global_asm!(
    ".globl crabby_user_enter",
    "crabby_user_enter:",
    // win64: rcx = frame ptr, rdx = *mut u64 save slot for kernel rsp.
    // Save callee-saved + xmm6-15 exactly like the cooperative
    // context switch, then restore the user frame and iretq.
    "push rbx",
    "push rbp",
    "push rdi",
    "push rsi",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 160",
    "movups [rsp + 0], xmm6",
    "movups [rsp + 16], xmm7",
    "movups [rsp + 32], xmm8",
    "movups [rsp + 48], xmm9",
    "movups [rsp + 64], xmm10",
    "movups [rsp + 80], xmm11",
    "movups [rsp + 96], xmm12",
    "movups [rsp + 112], xmm13",
    "movups [rsp + 128], xmm14",
    "movups [rsp + 144], xmm15",
    "mov [rdx], rsp",
    "mov rsp, rcx",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rbp",
    "pop rbx",
    "pop rdx",
    "pop rcx",
    "pop rax",
    "add rsp, 16", // vector + error code slots
    "iretq",
    ".globl crabby_user_leave",
    "crabby_user_leave:",
    // win64: rcx = saved kernel rsp. Restores stage-2 context and
    // returns into run_self_test as if crabby_user_enter returned.
    "mov rsp, rcx",
    "movups xmm6, [rsp + 0]",
    "movups xmm7, [rsp + 16]",
    "movups xmm8, [rsp + 32]",
    "movups xmm9, [rsp + 48]",
    "movups xmm10, [rsp + 64]",
    "movups xmm11, [rsp + 80]",
    "movups xmm12, [rsp + 96]",
    "movups xmm13, [rsp + 112]",
    "movups xmm14, [rsp + 128]",
    "movups xmm15, [rsp + 144]",
    "add rsp, 160",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rsi",
    "pop rdi",
    "pop rbp",
    "pop rbx",
    "ret",
);

extern "C" {
    fn crabby_user_enter(frame: *const cpu::InterruptFrame, save_rsp: *mut u64);
    fn crabby_user_leave(saved_rsp: u64) -> !;
}

fn frame_from_ctx(ctx: &UserContext) -> cpu::InterruptFrame {
    cpu::InterruptFrame {
        r15: ctx.r15,
        r14: ctx.r14,
        r13: ctx.r13,
        r12: ctx.r12,
        r11: ctx.r11,
        r10: ctx.r10,
        r9: ctx.r9,
        r8: ctx.r8,
        rdi: ctx.rdi,
        rsi: ctx.rsi,
        rbp: ctx.rbp,
        rbx: ctx.rbx,
        rdx: ctx.rdx,
        rcx: ctx.rcx,
        rax: ctx.rax,
        vector: 0,
        error_code: 0,
        rip: ctx.rip,
        cs: ctx.cs,
        rflags: ctx.rflags,
        rsp: ctx.rsp,
        ss: ctx.ss,
    }
}

fn ctx_from_frame(frame: &cpu::InterruptFrame) -> UserContext {
    UserContext {
        r15: frame.r15,
        r14: frame.r14,
        r13: frame.r13,
        r12: frame.r12,
        r11: frame.r11,
        r10: frame.r10,
        r9: frame.r9,
        r8: frame.r8,
        rdi: frame.rdi,
        rsi: frame.rsi,
        rbp: frame.rbp,
        rbx: frame.rbx,
        rdx: frame.rdx,
        rcx: frame.rcx,
        rax: frame.rax,
        rip: frame.rip,
        cs: frame.cs,
        rflags: process::sanitize_user_rflags(frame.rflags),
        rsp: frame.rsp,
        ss: frame.ss,
    }
}

// ---- process construction ----

fn map_kernel_stacks(store: &mut PoolStore, root: u64, cfg: &UserTestConfig) -> bool {
    let flags = pg::flags::PRESENT | pg::flags::WRITABLE | pg::flags::NO_EXECUTE;
    let mut map = |base_va: u64, base_phys: u64, pages: u64| -> bool {
        for i in 0..pages {
            if pg::map_page_4k(
                store,
                root,
                base_va + i * pg::PAGE_SIZE,
                base_phys + i * pg::PAGE_SIZE,
                flags,
            )
            .is_err()
            {
                return false;
            }
        }
        true
    };
    map(
        pg::kernel_stack_base_va(),
        cfg.kernel_stack_phys,
        pg::KERNEL_STACK_PAGES,
    ) && map(
        pg::df_stack_guard_va() + pg::PAGE_SIZE,
        cfg.df_stack_phys,
        pg::IST_STACK_PAGES,
    ) && map(
        pg::nmi_stack_guard_va() + pg::PAGE_SIZE,
        cfg.nmi_stack_phys,
        pg::IST_STACK_PAGES,
    )
}

fn build_proc(
    name: &'static str,
    elf_bytes: &[u8],
    argv0: &[u8],
    cfg: &UserTestConfig,
    serial: &mut Serial,
) -> Option<Proc> {
    let image: ElfImage = match elf::parse(elf_bytes, 0) {
        Ok(img) => img,
        Err(e) => {
            let _ = writeln!(serial, "user: ELF parse failed for {name}: {e:?}");
            return None;
        }
    };
    // Image pages must not claim the user stack/guard or the
    // APIC MMIO pages mapped UC in this root: stack mapping
    // would silently overwrite the image, and an image page over
    // the LAPIC would turn timer EOI into a user-frame write.
    let lapic_page = cfg.lapic_addr & !(pg::PAGE_SIZE - 1);
    let ioapic_page = cfg.ioapic_addr & !(pg::PAGE_SIZE - 1);
    let mut reserved = [(0u64, 0u64); 10];
    reserved[0] = (lapic_page, lapic_page + pg::PAGE_SIZE);
    reserved[1] = (ioapic_page, ioapic_page + pg::PAGE_SIZE);
    let extra = cfg.reserved_count.min(8);
    reserved[2..2 + extra].copy_from_slice(&cfg.reserved[..extra]);
    if process::image_conflicts_with_reserved(&image, &reserved[..2 + extra]) {
        let _ = writeln!(
            serial,
            "user: ELF image overlaps stack/guard/MMIO; refusing {name}"
        );
        return None;
    }
    let mut store = PoolStore;
    let identity = pg::build_identity(&mut store, cfg.identity_gib).ok()?;
    let root = identity.root_phys;
    if !map_kernel_stacks(&mut store, root, cfg) {
        return None;
    }
    // Uncacheable APIC pages, same as the kernel root: the timer
    // IRQ handler EOIs the LAPIC while a process CR3 is loaded.
    for mmio in [cfg.lapic_addr, cfg.ioapic_addr] {
        let page = mmio & !(pg::PAGE_SIZE - 1);
        if pg::map_page_4k(&mut store, root, page, page, pg::flags::MMIO_UC).is_err()
            || pg::translate(&store, root, page)
                .is_none_or(|t| t.flags & pg::flags::CACHE_DISABLE == 0)
        {
            let _ = writeln!(serial, "user: UC MMIO mapping failed for {page:#x}");
            return None;
        }
    }
    // Image pages: zeroed frame, file copies in, W^X leaf flags.
    let mut va = image.map_start;
    while va < image.map_end {
        if let Some(info) = elf::page_info(&image, va) {
            let frame = pool_alloc_frame()?;
            for copy in info.copies.iter().flatten() {
                let src = &elf_bytes
                    [copy.file_offset as usize..copy.file_offset as usize + copy.len as usize];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src.as_ptr(),
                        (frame + copy.dst_off as u64) as *mut u8,
                        src.len(),
                    );
                }
            }
            let mut flags = pg::flags::PRESENT | pg::flags::USER;
            if info.flags & pf::W != 0 {
                flags |= pg::flags::WRITABLE;
            }
            if info.flags & pf::X == 0 {
                flags |= pg::flags::NO_EXECUTE;
            }
            pg::map_page_4k(&mut store, root, va, frame, flags).ok()?;
        }
        va += pg::PAGE_SIZE;
    }
    // User stack: guard page below (never mapped), RW+NX pages.
    let stack_base = USER_STACK_TOP - USER_STACK_PAGES * pg::PAGE_SIZE;
    let mut top_frame = 0u64;
    for i in 0..USER_STACK_PAGES {
        let frame = pool_alloc_frame()?;
        if i == USER_STACK_PAGES - 1 {
            top_frame = frame;
        }
        pg::map_page_4k(
            &mut store,
            root,
            stack_base + i * pg::PAGE_SIZE,
            frame,
            pg::flags::PRESENT | pg::flags::USER | pg::flags::WRITABLE | pg::flags::NO_EXECUTE,
        )
        .ok()?;
    }
    let stack_buf =
        unsafe { core::slice::from_raw_parts_mut(top_frame as *mut u8, pg::PAGE_SIZE as usize) };
    let rsp = elf::build_initial_stack(stack_buf, USER_STACK_TOP, &image, argv0).ok()?;

    // Isolation self-checks before this root is ever loaded.
    let kstack = pg::translate(&store, root, pg::kernel_stack_top_va() - 8);
    let checks = kstack.is_some_and(|t| {
        t.phys == cfg.kernel_stack_phys + pg::KERNEL_STACK_PAGES * pg::PAGE_SIZE - 8
    }) && pg::user_accessible(&store, root, image.entry, false, true)
        && pg::user_accessible(&store, root, USER_STACK_TOP - 8, true, false)
        && !pg::user_accessible(&store, root, stack_base - pg::PAGE_SIZE, false, false)
        && !pg::user_accessible(&store, root, 0x1000, false, false)
        && !pg::user_accessible(&store, root, pg::kernel_stack_top_va() - 8, false, false);
    let _ = writeln!(
        serial,
        "user: {name} elf ok entry={:#x} segments={} pages={} root={:#x} rsp={:#x} isolation-checks={}",
        image.entry,
        image.segment_count,
        elf::mapped_page_count(&image),
        root,
        rsp,
        if checks { "ok" } else { "FAILED" }
    );
    if !checks {
        return None;
    }
    Some(Proc {
        name,
        root_phys: root,
        space: AddressSpace::from_image_checked(&image)?,
        ctx: UserContext::for_entry(image.entry, rsp),
        brk_mapped_end: image.map_end,
        reserved,
        reserved_count: 2 + extra,
        exit_code: None,
        killed_by: None,
        writes: 0,
        syscalls: 0,
    })
}

// ---- scheduling glue ----

/// Resume `next` (already made current by the scheduler) by
/// rewriting the trap frame, or leave userspace if next is idle.
/// Never returns when leaving.
fn resume(frame: &mut cpu::InterruptFrame, next: Option<TaskId>) {
    match next {
        Some(id) if id != IDLE_ID => {
            let proc =
                unsafe { (*core::ptr::addr_of!(PROCS))[id.slot()] }.expect("resume with no proc");
            if !proc.ctx.validate() {
                let mut serial = Serial;
                let _ = writeln!(
                    serial,
                    "user: refusing to resume pid={} with invalid context rip={:#x} cs={:#x}",
                    id.slot(),
                    proc.ctx.rip,
                    proc.ctx.cs
                );
                leave_userspace();
            }
            *frame = frame_from_ctx(&proc.ctx);
            unsafe {
                *core::ptr::addr_of_mut!(SWITCHES) += 1;
                cpu::write_cr3(proc.root_phys);
            }
        }
        _ => leave_userspace(),
    }
}

fn leave_userspace() -> ! {
    unsafe {
        *core::ptr::addr_of_mut!(ACTIVE) = false;
        cpu::write_cr3(*core::ptr::addr_of!(KERNEL_CR3));
        crabby_user_leave(*core::ptr::addr_of!(SAVED_KERNEL_RSP));
    }
}

fn save_current(frame: &cpu::InterruptFrame) {
    if let Some(cur) = sched().current() {
        if cur != IDLE_ID {
            unsafe {
                if let Some(proc) = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()].as_mut() {
                    proc.ctx = ctx_from_frame(frame);
                }
            }
        }
    }
}

pub fn is_active() -> bool {
    unsafe { *core::ptr::addr_of!(ACTIVE) }
}

/// Timer tick while userspace may be running: sync scheduler time,
/// enforce the watchdog, preempt a busy ring-3 process whose slice
/// expired. Called from interrupt dispatch after EOI.
pub fn on_timer_tick(frame: &mut cpu::InterruptFrame) {
    if !is_active() {
        return;
    }
    let now = cpu::ticks();
    if now > unsafe { *core::ptr::addr_of!(DEADLINE_TICK) } {
        let mut serial = Serial;
        let _ = writeln!(
            serial,
            "user: watchdog deadline exceeded, leaving userspace"
        );
        unsafe { *core::ptr::addr_of_mut!(TIMED_OUT) = true };
        leave_userspace();
    }
    let s = sched();
    while s.ticks() < now {
        s.tick();
    }
    if frame.cs & 0b11 != 3 {
        return; // kernel context: never preempted in this rung
    }
    if sched().need_resched() {
        let from = sched().current();
        save_current(frame);
        let next = sched().pick_next();
        if next != from {
            unsafe { *core::ptr::addr_of_mut!(PREEMPTIONS) += 1 };
            resume(frame, next);
        }
    }
}

/// A CPU exception from ring 3 kills the process, not the kernel.
pub fn handle_user_fault(frame: &mut cpu::InterruptFrame, cr2: Option<u64>) {
    let vector = frame.vector as u8;
    let cur = sched().current().unwrap_or(IDLE_ID);
    let mut serial = Serial;
    if cur == IDLE_ID || unsafe { (*core::ptr::addr_of!(PROCS))[cur.slot()].is_none() } {
        // Fault with no user process current: nothing to kill,
        // and killing idle would strand the scheduler.
        let _ = writeln!(
            serial,
            "user: fault vector={vector} with no process; leaving"
        );
        leave_userspace();
    }
    let _ = writeln!(
        serial,
        "user: pid={} killed by vector={vector} ({}) error={:#x} rip={:#x} cr2={:#x}",
        cur.slot(),
        exception_name(vector),
        frame.error_code,
        frame.rip,
        cr2.unwrap_or(0)
    );
    unsafe {
        if let Some(proc) = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()].as_mut() {
            proc.killed_by = Some(vector);
        }
    }
    let next = sched().kill(cur).ok().flatten();
    resume(frame, next);
}

// ---- syscalls ----

fn copy_from_user(root: u64, ptr: u64, len: u64, buf: &mut [u8]) -> bool {
    if len as usize > buf.len() {
        return false;
    }
    // Page-walk every page before copying (VMA check already done
    // in core dispatch; this catches table/VMA disagreement).
    let mut va = ptr & !(pg::PAGE_SIZE - 1);
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    let store = PoolStore;
    while va < end {
        if !pg::user_accessible(&store, root, va, false, false) {
            return false;
        }
        va += pg::PAGE_SIZE;
    }
    unsafe {
        if *core::ptr::addr_of!(SMAP_ON) {
            core::arch::asm!("stac", options(nomem, nostack));
        }
        for i in 0..len as usize {
            buf[i] = core::ptr::read_volatile((ptr + i as u64) as *const u8);
        }
        if *core::ptr::addr_of!(SMAP_ON) {
            core::arch::asm!("clac", options(nomem, nostack));
        }
    }
    true
}

fn sync_brk_mappings(proc: &mut Proc) -> u64 {
    // Never sync mappings to a forged break (overflow, stack,
    // kernel space): leave mappings exactly as they are.
    if !proc.space.brk_invariants_ok()
        || proc.brk_mapped_end < proc.space.brk_start
        || proc.brk_mapped_end > proc.space.brk_max
        || !proc.brk_mapped_end.is_multiple_of(pg::PAGE_SIZE)
    {
        return proc.brk_mapped_end;
    }
    let target = proc
        .space
        .brk_current
        .div_ceil(pg::PAGE_SIZE)
        .saturating_mul(pg::PAGE_SIZE);
    // brk must not grow into a kernel identity range either.
    if proc.reserved[..proc.reserved_count]
        .iter()
        .any(|&(rstart, rend)| rstart < rend && proc.space.brk_start < rend && rstart < target)
    {
        proc.space.brk_current = proc.brk_mapped_end;
        return proc.space.brk_current;
    }
    let mut store = PoolStore;
    while proc.brk_mapped_end < target {
        let Some(frame) = pool_alloc_frame() else {
            // Roll the break back to what is actually mapped.
            proc.space.brk_current = proc.brk_mapped_end;
            return proc.space.brk_current;
        };
        if pg::map_page_4k(
            &mut store,
            proc.root_phys,
            proc.brk_mapped_end,
            frame,
            pg::flags::PRESENT | pg::flags::USER | pg::flags::WRITABLE | pg::flags::NO_EXECUTE,
        )
        .is_err()
        {
            proc.space.brk_current = proc.brk_mapped_end;
            return proc.space.brk_current;
        }
        proc.brk_mapped_end += pg::PAGE_SIZE;
    }
    while proc.brk_mapped_end > target {
        proc.brk_mapped_end -= pg::PAGE_SIZE;
        // Frame returns to the pool only in accounting terms; the
        // bump pool does not reuse it this rung.
        let _ = pg::unmap_page_4k(&mut store, proc.root_phys, proc.brk_mapped_end);
    }
    // Flush stale translations for unmapped brk pages.
    unsafe { cpu::write_cr3(proc.root_phys) };
    proc.space.brk_current
}

pub fn handle_syscall(frame: &mut cpu::InterruptFrame) {
    if !is_active() || frame.cs & 0b11 != 3 {
        frame.rax = process::errno::ENOSYS as u64;
        return;
    }
    let cur = sched().current().unwrap_or(IDLE_ID);
    if cur == IDLE_ID || unsafe { (*core::ptr::addr_of!(PROCS))[cur.slot()].is_none() } {
        frame.rax = process::errno::ENOSYS as u64;
        return;
    }
    let (number, a0, a1, a2) = (frame.rax, frame.rdi, frame.rsi, frame.rdx);
    let action = unsafe {
        let proc = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()]
            .as_mut()
            .expect("syscall with no proc");
        proc.syscalls += 1;
        let mut ctx = SyscallContext {
            pid: cur.slot() as u64,
            ticks: cpu::ticks(),
            space: &mut proc.space,
        };
        process::dispatch(number, a0, a1, a2, &mut ctx)
    };
    match action {
        SyscallAction::Return(v) => frame.rax = v as u64,
        SyscallAction::Write { ptr, len } => {
            let root = unsafe { (*core::ptr::addr_of!(PROCS))[cur.slot()].unwrap().root_phys };
            let mut buf = [0u8; process::WRITE_MAX as usize];
            if copy_from_user(root, ptr, len, &mut buf) {
                let serial = Serial;
                // Prefix every user line with "user| " so a
                // process cannot forge smoke markers
                // (CRABBY-KERNEL-*-OK) at line granularity.
                for &b in b"user| " {
                    serial.write_byte(b);
                }
                for &b in &buf[..len as usize] {
                    match b {
                        b'\n' => {
                            serial.write_byte(b'\r');
                            serial.write_byte(b'\n');
                            for &p in b"user| " {
                                serial.write_byte(p);
                            }
                        }
                        b'\t' | 0x20..=0x7E => serial.write_byte(b),
                        _ => serial.write_byte(b'.'),
                    }
                }
                unsafe {
                    if let Some(proc) = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()].as_mut() {
                        proc.writes += 1;
                    }
                }
                frame.rax = len;
            } else {
                frame.rax = process::errno::EFAULT as u64;
            }
        }
        SyscallAction::Yield => {
            frame.rax = 0;
            save_current(frame);
            let next = sched().yield_current();
            resume(frame, next);
        }
        SyscallAction::Brk(_) => {
            let value = unsafe {
                let proc = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()]
                    .as_mut()
                    .unwrap();
                sync_brk_mappings(proc)
            };
            frame.rax = value;
        }
        SyscallAction::Exit(code) => {
            let mut serial = Serial;
            let name = unsafe { (*core::ptr::addr_of!(PROCS))[cur.slot()].unwrap().name };
            let _ = writeln!(serial, "user: pid={} ({name}) exit code={code}", cur.slot());
            unsafe {
                if let Some(proc) = (*core::ptr::addr_of_mut!(PROCS))[cur.slot()].as_mut() {
                    proc.exit_code = Some(code);
                }
            }
            let next = sched().exit_current().ok().flatten();
            resume(frame, next);
        }
    }
}

// ---- self-test driver ----

/// Load init-a/init-b/rogue, run them preemptively to completion,
/// verify exit codes + rogue kill + preemption happened. Returns
/// true only if every expectation held.
pub fn run_self_test(cfg: &UserTestConfig, serial: &mut Serial) -> bool {
    unsafe {
        *core::ptr::addr_of_mut!(POOL_NEXT) = cfg.pool_base;
        *core::ptr::addr_of_mut!(POOL_END) = cfg.pool_base + cfg.pool_pages * pg::PAGE_SIZE;
        *core::ptr::addr_of_mut!(POOL_USED) = 0;
        *core::ptr::addr_of_mut!(PROCS) = [None; MAX_PROCS];
        *core::ptr::addr_of_mut!(SCHED) = Scheduler::new();
        *core::ptr::addr_of_mut!(PREEMPTIONS) = 0;
        *core::ptr::addr_of_mut!(SWITCHES) = 0;
        *core::ptr::addr_of_mut!(TIMED_OUT) = false;
    }
    let (smep, smap) = cpu::enable_smep_smap();
    unsafe { *core::ptr::addr_of_mut!(SMAP_ON) = smap };
    let _ = writeln!(
        serial,
        "user: pool {} pages at {:#x}, SMEP={} SMAP={} (CPUID-gated)",
        cfg.pool_pages, cfg.pool_base, smep, smap
    );

    // Idle first, sync scheduler time to the live timer (charges
    // idle, ages nobody), then spawn the processes.
    let idle = match sched().spawn("idle", PRIORITY_IDLE) {
        Ok(id) => id,
        Err(_) => return false,
    };
    if idle != IDLE_ID || sched().set_current(idle).is_err() {
        return false;
    }
    while sched().ticks() < cpu::ticks() {
        sched().tick();
    }
    let specs: [(&'static str, &[u8], &[u8]); 3] = [
        ("init-a", INIT_A, b"init-a"),
        ("init-b", INIT_B, b"init-b"),
        ("rogue", ROGUE, b"rogue"),
    ];
    for (name, bytes, argv0) in specs {
        // Priority 0: 2-tick quantum (20 ms) so busy loops are
        // visibly preempted many times.
        let id = match sched().spawn(name, 0) {
            Ok(id) => id,
            Err(_) => return false,
        };
        let Some(proc) = build_proc(name, bytes, argv0, cfg, serial) else {
            return false;
        };
        unsafe { (*core::ptr::addr_of_mut!(PROCS))[id.slot()] = Some(proc) };
    }
    let first = sched().pick_next();
    let Some(first_id) = first.filter(|&id| id != IDLE_ID) else {
        return false;
    };
    let (rsp0, gate_sel, gate_attr, gate_ist) = cpu::tss_rsp0_and_syscall_gate();
    let _ = writeln!(
        serial,
        "user: tss rsp0={rsp0:#x} syscall gate sel={gate_sel:#x} attr={gate_attr:#x} ist={gate_ist}"
    );
    let first_proc = unsafe { (*core::ptr::addr_of!(PROCS))[first_id.slot()].unwrap() };
    let frame = frame_from_ctx(&first_proc.ctx);
    unsafe {
        *core::ptr::addr_of_mut!(KERNEL_CR3) = cpu::read_cr3();
        *core::ptr::addr_of_mut!(DEADLINE_TICK) = cpu::ticks() + 1000; // ~10 s
        *core::ptr::addr_of_mut!(ACTIVE) = true;
        cpu::cli();
        cpu::write_cr3(first_proc.root_phys);
        // Returns via crabby_user_leave when the last process exits
        // (or the watchdog fires), with IF cleared.
        crabby_user_enter(&frame, core::ptr::addr_of_mut!(SAVED_KERNEL_RSP));
        cpu::sti();
    }

    let procs = unsafe { *core::ptr::addr_of!(PROCS) };
    let (a, b, rogue) = (procs[1].unwrap(), procs[2].unwrap(), procs[3].unwrap());
    let preemptions = unsafe { *core::ptr::addr_of!(PREEMPTIONS) };
    let switches = unsafe { *core::ptr::addr_of!(SWITCHES) };
    let pool_used = unsafe { *core::ptr::addr_of!(POOL_USED) };
    let timed_out = unsafe { *core::ptr::addr_of!(TIMED_OUT) };
    for (id, proc) in [(1usize, a), (2, b), (3, rogue)] {
        let _ = writeln!(
            serial,
            "user: pid={id} {} exit={:?} killed_by={:?} syscalls={} writes={}",
            proc.name, proc.exit_code, proc.killed_by, proc.syscalls, proc.writes
        );
    }
    let _ = writeln!(
        serial,
        "user: preemptions={preemptions} switches={switches} pool_frames_used={pool_used}/{} timed_out={timed_out}",
        cfg.pool_pages
    );
    // 43 writes each for init-a/b: hello, efault-ok, 40 chars, done.
    !timed_out
        && a.exit_code == Some(11)
        && b.exit_code == Some(22)
        && rogue.exit_code.is_none()
        && rogue.killed_by == Some(14)
        && a.writes == 43
        && b.writes == 43
        && preemptions >= 3
}
