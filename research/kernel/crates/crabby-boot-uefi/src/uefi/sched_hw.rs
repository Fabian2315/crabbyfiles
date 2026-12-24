//! Scheduler shell: cooperative kernel tasks with real context
//! switching. Policy (who runs next) is the host-tested core
//! scheduler (`crabby_kernel_core::sched`); this file owns stacks,
//! the switch asm, and the idle loop.
//!
//! Scope, stated plainly:
//! * Cooperative only. The APIC timer drives tick accounting and
//!   sleep wakeups (synced at every scheduling point), but a task
//!   that never yields/sleeps/exits keeps the CPU. Preemptive
//!   switching on IRQ return needs an IRQ-stack + FPU-state design
//!   first (docs/SCHED_HEAP.md).
//! * Kernel tasks only (ring 0, shared address space) in this
//!   file. Ring-3 processes with per-process page tables and
//!   timer preemption live in user_hw.rs, reusing the same core
//!   scheduler policy.
//! * Task stacks come from the heap arena (16 KiB, canary at the
//!   bottom, checked on exit). Heap stacks have no guard page —
//!   overflow corrupts the neighbouring heap block and is caught
//!   by canary/heap validation after the fact, not by a fault.
//!   Guarded stacks via the paging layer are the next rung.
//! * Context switch saves the win64 callee-saved set (the UEFI
//!   target ABI): rbx, rbp, rdi, rsi, r12-r15, xmm6-xmm15, rsp.
//!   Caller-saved state is the compiler's business at the yield
//!   call site, exactly like a normal function call. MXCSR/x87
//!   control are assumed uniform across kernel tasks (true today;
//!   revisit with userspace/FPU ownership).

use core::fmt::Write as _;

use crabby_kernel_core::sched::{Scheduler, TaskId, PRIORITY_IDLE};

use super::{cpu, heap_hw, Serial};

const MAX_TASKS: usize = 8;
const STACK_SIZE: usize = 16 * 1024;
const STACK_CANARY: u64 = 0xCA9A_12CA_9A12_CA9A;

core::arch::global_asm!(
    ".globl crabby_context_switch",
    "crabby_context_switch:",
    // win64: rcx = *mut u64 (save old rsp here), rdx = new rsp.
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
    "mov [rcx], rsp",
    "mov rsp, rdx",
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
    fn crabby_context_switch(old_rsp: *mut u64, new_rsp: u64);
}

static mut SCHED: Scheduler<MAX_TASKS> = Scheduler::new();
static mut SAVED_RSP: [u64; MAX_TASKS] = [0; MAX_TASKS];
static mut ENTRIES: [Option<fn()>; MAX_TASKS] = [None; MAX_TASKS];
static mut STACKS: [usize; MAX_TASKS] = [0; MAX_TASKS]; // heap ptrs as usize
static mut COUNTERS: [u64; MAX_TASKS] = [0; MAX_TASKS];

fn sched() -> &'static mut Scheduler<MAX_TASKS> {
    unsafe { &mut *core::ptr::addr_of_mut!(SCHED) }
}

/// Fold elapsed APIC timer ticks into the scheduler (wakes
/// sleepers, charges runtime, ages ready tasks). Called at every
/// scheduling point; the IRQ handler itself only counts ticks.
fn sync_ticks() {
    let now = cpu::ticks();
    let s = sched();
    while s.ticks() < now {
        s.tick();
    }
}

/// Switch stacks from `from` to `to`. Explicit both ends because
/// the core scheduler's pick/yield/sleep/exit calls have already
/// made `to` the current task by the time we switch — deriving
/// `from` from `sched().current()` here would name the incoming
/// task and turn the switch into a no-op (a bug the QEMU smoke
/// caught immediately: tasks never ran, idle hit the deadline).
fn switch_to(from: usize, to: usize) {
    if from == to {
        return;
    }
    unsafe {
        let old = core::ptr::addr_of_mut!(SAVED_RSP).cast::<u64>().add(from);
        let new_rsp = (*core::ptr::addr_of!(SAVED_RSP))[to];
        crabby_context_switch(old, new_rsp);
    }
}

fn current_id() -> usize {
    // Shell arrays are per-slot; identity checks use TaskId.
    sched().current().expect("no current task").slot()
}

/// Voluntarily yield to the next task per scheduler policy.
pub fn task_yield() {
    sync_ticks();
    let from = current_id();
    if let Some(next) = sched().yield_current() {
        switch_to(from, next.slot());
    }
}

/// Sleep the current task for `ticks` timer ticks (100 Hz nominal).
pub fn task_sleep(ticks: u64) {
    sync_ticks();
    let from = current_id();
    if let Ok(Some(next)) = sched().sleep_current(ticks) {
        switch_to(from, next.slot());
    }
}

fn task_exit() -> ! {
    sync_ticks();
    let from = current_id();
    if let Ok(Some(next)) = sched().exit_current() {
        switch_to(from, next.slot());
    }
    // Exited tasks are never rescheduled; reaching here is a bug.
    loop {
        cpu::cli();
        cpu::hlt();
    }
}

extern "C" fn task_trampoline() -> ! {
    let id = sched().current().expect("trampoline with no current");
    let entry = unsafe { (*core::ptr::addr_of!(ENTRIES))[id.slot()] }.expect("task with no entry");
    entry();
    task_exit()
}

/// Build the initial stack frame the switch asm will "restore":
/// xmm area (160 B), callee-saved regs in pop order (64 B),
/// return address = trampoline. Frame top is 8 mod 16 so the
/// trampoline sees the win64 entry alignment (rsp % 16 == 8).
fn init_stack(stack_base: usize) -> u64 {
    let stack_end = stack_base + STACK_SIZE;
    let frame_top = (stack_end & !0xF) - 8;
    let ret_slot = frame_top - 8;
    let rsp = ret_slot - 64 - 160;
    unsafe {
        core::ptr::write_bytes(rsp as *mut u8, 0, 160 + 64);
        core::ptr::write_volatile(stack_base as *mut u64, STACK_CANARY);
        core::ptr::write_volatile(
            ret_slot as *mut u64,
            task_trampoline as *const () as usize as u64,
        );
    }
    rsp as u64
}

fn bump(id: usize, by: u64) {
    unsafe {
        (*core::ptr::addr_of_mut!(COUNTERS))[id] += by;
    }
}

// Self-test task bodies. Spawn order fixes ids: idle=0, alpha=1,
// beta=2, gamma=3. Expected counters: alpha 5, beta 20, gamma 3.
fn task_alpha() {
    let mut serial = Serial;
    let _ = writeln!(serial, "sched task alpha (pri2) start");
    for _ in 0..5 {
        bump(1, 1);
        task_yield();
    }
    let _ = writeln!(serial, "sched task alpha exit");
}
fn task_beta() {
    let mut serial = Serial;
    let _ = writeln!(serial, "sched task beta (pri3) start");
    task_sleep(3);
    bump(2, 10);
    task_sleep(3);
    bump(2, 10);
    let _ = writeln!(serial, "sched task beta exit");
}
fn task_gamma() {
    let mut serial = Serial;
    let _ = writeln!(serial, "sched task gamma (pri2) start");
    for _ in 0..3 {
        bump(3, 1);
        task_sleep(2);
    }
    let _ = writeln!(serial, "sched task gamma exit");
}

/// Spawn idle + 3 tasks on heap stacks and run until all exit
/// (bounded by a tick deadline so a wedged task fails the boot
/// test instead of hanging it). Verifies counters, stack
/// canaries, and that stacks return to the heap cleanly.
pub fn run_self_test(serial: &mut Serial) -> bool {
    let s = sched();
    let idle = match s.spawn("idle", PRIORITY_IDLE) {
        Ok(id) => id,
        Err(_) => return false,
    };
    // The stage-2 context *is* the idle task.
    if sched().set_current(idle).is_err() {
        return false;
    }
    let specs: [(&'static str, u8, fn()); 3] = [
        ("alpha", 2, task_alpha),
        ("beta", 3, task_beta),
        ("gamma", 2, task_gamma),
    ];
    for (name, pri, entry) in specs {
        let id = match sched().spawn(name, pri) {
            Ok(id) => id,
            Err(_) => return false,
        };
        let Some(stack) = heap_hw::alloc_zeroed(STACK_SIZE, 16) else {
            let _ = writeln!(serial, "sched: stack alloc failed for {}", name);
            return false;
        };
        unsafe {
            (*core::ptr::addr_of_mut!(ENTRIES))[id.slot()] = Some(entry);
            (*core::ptr::addr_of_mut!(STACKS))[id.slot()] = stack as usize;
            (*core::ptr::addr_of_mut!(SAVED_RSP))[id.slot()] = init_stack(stack as usize);
        }
    }
    // Idle is the current (stage-2) context; the loop picks first.
    sync_ticks();
    let _ = writeln!(
        serial,
        "sched: {} tasks spawned (idle + alpha/beta/gamma), ticks={}",
        sched().task_count(),
        sched().ticks()
    );
    let deadline = cpu::ticks() + 500; // ~5 s at 100 Hz
    loop {
        sync_ticks();
        if sched().all_exited_except(idle) {
            break;
        }
        if cpu::ticks() > deadline {
            let _ = writeln!(serial, "sched: deadline exceeded, tasks wedged");
            return false;
        }
        let from = current_id();
        match sched().pick_next() {
            Some(next) if next != idle => switch_to(from, next.slot()),
            // Pause, not hlt: deadline must be rechecked even
            // if the timer stops delivering.
            _ => cpu::pause(),
        }
    }

    let counters = unsafe { *core::ptr::addr_of!(COUNTERS) };
    let mut ok = counters[1] == 5 && counters[2] == 20 && counters[3] == 3;
    for id in 1..=3usize {
        let stack = unsafe { (*core::ptr::addr_of!(STACKS))[id] };
        let canary = unsafe { core::ptr::read_volatile(stack as *const u64) };
        if canary != STACK_CANARY {
            let _ = writeln!(serial, "sched: stack canary smashed for task {}", id);
            ok = false;
        }
        if let Some(t) = sched().task(TaskId::from_raw_parts(id, 1)) {
            let _ = writeln!(
                serial,
                "sched task {}: state={:?} runtime_ticks={} switches_in={} counter={}",
                t.name, t.state, t.runtime_ticks, t.switches_in, counters[id]
            );
        }
        ok &= heap_hw::free(stack as *mut u8);
    }
    let _ = writeln!(
        serial,
        "sched: all tasks exited, total_switches={}, sched_ticks={}, counters alpha={} beta={} gamma={}",
        sched().total_switches(),
        sched().ticks(),
        counters[1], counters[2], counters[3]
    );
    if let Some(stats) = heap_hw::stats() {
        let _ = writeln!(
            serial,
            "heap after sched: used_blocks={} free_blocks={} live={}",
            stats.used_blocks, stats.free_blocks, stats.live_payload_bytes
        );
        ok &= stats.used_blocks == 0 && stats.live_payload_bytes == 0;
    } else {
        ok = false;
    }
    ok
}
