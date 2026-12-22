//! Scheduler, subset implementation: fixed-capacity task table,
//! priority + round-robin + aging, sleep/block/wake, tick
//! accounting. Pure decision logic — no context switching, no
//! stacks, no asm here; the hardware shell owns those and asks
//! this module *who runs next*.
//!
//! Design (full rationale in `../../docs/SCHED_HEAP.md`):
//!
//! * Priorities 0 (highest) ..= 7 (idle). Within a priority,
//!   round-robin with a per-task quantum; a higher-priority ready
//!   task always wins at the next scheduling point. This is the
//!   classic, predictable starting point — not CFS/vruntime, which
//!   needs per-task load tracking and a fairness policy decision
//!   we have not made yet, and not EDF, which needs admission
//!   control. The interface (`tick`, `pick_next`, `need_resched`)
//!   is shaped so the policy can be replaced without touching the
//!   context-switch shell.
//! * Aging prevents starvation: a ready task that waits
//!   [`AGING_INTERVAL_TICKS`] is boosted one effective priority
//!   level (reset when it runs). A low-priority task under a
//!   busy high-priority load therefore still runs, bounded by
//!   7 intervals.
//! * Scheduling points are explicit: timer tick sets
//!   `need_resched`, and the shell reschedules at yield / sleep /
//!   block / exit and (once preemption lands) on IRQ return. This
//!   subset is cooperative at the switch level — the timer drives
//!   accounting and wakeups, tasks yield — because preemptive
//!   switching from the interrupt frame needs the IRQ stack and
//!   FPU/SSE state story finished first. Stated plainly: a task
//!   that never yields starves the machine in this subset, which
//!   is why it only runs kernel self-test tasks today.
//! * Fixed capacity, no allocation: the task table exists before
//!   the heap does, and spawn failure is an error, not a realloc.
//! * One CPU. SMP runqueues, affinity, and load balancing are a
//!   later rung; nothing here pretends otherwise.

pub const PRIORITY_LEVELS: u8 = 8;
pub const PRIORITY_IDLE: u8 = PRIORITY_LEVELS - 1;
/// Ready-wait ticks per aging boost.
pub const AGING_INTERVAL_TICKS: u64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    /// Waiting for an explicit wake (I/O completion, lock, IPC).
    Blocked,
    /// Waiting until a tick deadline.
    Sleeping,
    Exited,
}

#[derive(Debug, Clone, Copy)]
pub struct Task {
    pub name: &'static str,
    pub state: TaskState,
    pub base_priority: u8,
    /// Base priority minus aging boosts (lower = more urgent).
    pub effective_priority: u8,
    pub slice_remaining: u32,
    pub sleep_until_tick: u64,
    /// Deadline overflowed u64: sleep until explicit wake.
    pub sleep_forever: bool,
    pub runtime_ticks: u64,
    pub wait_ticks: u64,
    pub switches_in: u64,
}

impl Task {
    const EMPTY: Self = Task {
        name: "",
        state: TaskState::Exited,
        base_priority: PRIORITY_IDLE,
        effective_priority: PRIORITY_IDLE,
        slice_remaining: 0,
        sleep_until_tick: 0,
        sleep_forever: false,
        runtime_ticks: 0,
        wait_ticks: 0,
        switches_in: 0,
    };

    /// Quantum in ticks by priority: urgent tasks get shorter
    /// slices (latency), background tasks longer (throughput).
    pub fn quantum(priority: u8) -> u32 {
        match priority {
            0..=1 => 2,
            2..=4 => 5,
            _ => 10,
        }
    }
}

/// Generation-tagged task identity: slot plus the generation
/// of that slot's current occupant. A stale id from a slot's
/// previous life names nothing -- wake/kill/reap/inspect with
/// it fail instead of acting on the recycled task (slot ABA).
/// `from_raw_parts` models a shell presenting arbitrary
/// integers; the scheduler validates generation on every use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskId {
    slot: usize,
    generation: u32,
}

impl TaskId {
    pub const fn from_raw_parts(slot: usize, generation: u32) -> Self {
        TaskId { slot, generation }
    }
    pub const fn slot(self) -> usize {
        self.slot
    }
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    TableFull,
    InvalidPriority,
    NoCurrentTask,
    InvalidTask,
}

pub struct Scheduler<const N: usize> {
    tasks: [Option<Task>; N],
    /// Per-slot generation, bumped on every (re)spawn into the
    /// slot. A slot at u32::MAX is retired, never wrapped.
    generations: [u32; N],
    current: Option<TaskId>,
    last_picked: Option<TaskId>,
    ticks: u64,
    total_switches: u64,
}

impl<const N: usize> Scheduler<N> {
    pub const fn new() -> Self {
        Scheduler {
            tasks: [None; N],
            generations: [0; N],
            current: None,
            last_picked: None,
            ticks: 0,
            total_switches: 0,
        }
    }

    pub fn ticks(&self) -> u64 {
        self.ticks
    }
    pub fn current(&self) -> Option<TaskId> {
        self.current
    }
    pub fn total_switches(&self) -> u64 {
        self.total_switches
    }
    pub fn task(&self, id: TaskId) -> Option<&Task> {
        if self.generations.get(id.slot) != Some(&id.generation) {
            return None;
        }
        self.tasks.get(id.slot).and_then(|t| t.as_ref())
    }
    fn id_of(&self, slot: usize) -> TaskId {
        TaskId {
            slot,
            generation: self.generations[slot],
        }
    }
    fn task_mut(&mut self, id: TaskId) -> Option<&mut Task> {
        if self.generations.get(id.slot) != Some(&id.generation) {
            return None;
        }
        self.tasks.get_mut(id.slot).and_then(|t| t.as_mut())
    }
    pub fn task_count(&self) -> usize {
        self.tasks.iter().flatten().count()
    }

    pub fn spawn(&mut self, name: &'static str, priority: u8) -> Result<TaskId, SchedError> {
        // Names end up in boot logs: bounded printable ASCII,
        // no log-line injection through a task name.
        if name.is_empty()
            || name.len() > 64
            || name.starts_with(' ')
            || name.ends_with(' ')
            || !name.bytes().all(|b| (0x20..0x7F).contains(&b))
        {
            return Err(SchedError::InvalidTask);
        }
        if priority >= PRIORITY_LEVELS {
            return Err(SchedError::InvalidPriority);
        }
        // Task names are the log/shell identity: two live tasks
        // with one name make fault logs and all_exited_except
        // ambiguous. An exited task's name is free again.
        if self
            .tasks
            .iter()
            .flatten()
            .any(|t| t.state != TaskState::Exited && t.name.eq_ignore_ascii_case(name))
        {
            return Err(SchedError::InvalidTask);
        }
        // Prefer a never-used slot; reuse an exited slot only
        // when none is fresh (keeps the shell's per-slot state
        // from churning). Reuse is safe against stale ids
        // either way: the slot generation bumps, so an id from
        // the previous life validates against nothing. A slot
        // whose generation would wrap is retired.
        let reusable = |i: usize| self.generations[i] < u32::MAX;
        let chosen = self
            .tasks
            .iter()
            .enumerate()
            .position(|(i, slot)| slot.is_none() && reusable(i))
            .or_else(|| {
                self.tasks.iter().enumerate().position(|(i, slot)| {
                    slot.as_ref().is_some_and(|t| t.state == TaskState::Exited) && reusable(i)
                })
            });
        let Some(i) = chosen else {
            return Err(SchedError::TableFull);
        };
        if self.last_picked.is_some_and(|id| id.slot == i) {
            // Round-robin must not skip the new task because
            // its slot was the last one picked in a prior life.
            self.last_picked = None;
        }
        if self.current.is_some_and(|id| id.slot == i) {
            self.current = None;
        }
        self.generations[i] += 1;
        self.tasks[i] = Some(Task {
            name,
            state: TaskState::Ready,
            base_priority: priority,
            effective_priority: priority,
            slice_remaining: Task::quantum(priority),
            ..Task::EMPTY
        });
        Ok(self.id_of(i))
    }

    /// Bootstrap: declare `id` the currently running task (the
    /// idle/boot context that exists before the first pick).
    pub fn set_current(&mut self, id: TaskId) -> Result<(), SchedError> {
        match self.task(id) {
            None => return Err(SchedError::InvalidTask),
            // Bootstrap only: a sleeping/blocked/exited task must
            // go through wake/pick, not be declared running.
            Some(t) if !matches!(t.state, TaskState::Ready | TaskState::Running) => {
                return Err(SchedError::InvalidTask)
            }
            _ => {}
        }
        // Demote any previous runner: exactly one Running task.
        if let Some(cur) = self.current {
            if cur != id {
                if let Some(t) = self.tasks[cur.slot].as_mut() {
                    if t.state == TaskState::Running {
                        t.state = TaskState::Ready;
                    }
                }
            }
        }
        let t = self.tasks[id.slot].as_mut().unwrap();
        t.state = TaskState::Running;
        // Declaring a task running starts a fresh slice at its
        // base priority: carrying an aged effective priority in
        // would let a low-base task hold the CPU over urgent
        // ready tasks for a full quantum.
        t.effective_priority = t.base_priority;
        t.wait_ticks = 0;
        t.slice_remaining = Task::quantum(t.base_priority);
        self.current = Some(id);
        self.last_picked = Some(id);
        Ok(())
    }

    /// Advance time by one tick: charge the running task, wake
    /// expired sleepers, age ready tasks. Called from the timer
    /// path (shell) or the idle loop; must stay O(N) and
    /// allocation-free so it is IRQ-context safe in principle.
    pub fn tick(&mut self) {
        // At saturation time cannot advance: a sleeper whose
        // deadline saturated to u64::MAX must not wake merely
        // because sleep_until <= ticks is already true.
        let saturated = self.ticks == u64::MAX;
        self.ticks = self.ticks.saturating_add(1);
        if let Some(cur) = self.current {
            if let Some(t) = self.tasks[cur.slot].as_mut() {
                if t.state == TaskState::Running {
                    t.runtime_ticks = t.runtime_ticks.saturating_add(1);
                    t.slice_remaining = t.slice_remaining.saturating_sub(1);
                }
            }
        }
        for slot in self.tasks.iter_mut().flatten() {
            match slot.state {
                TaskState::Sleeping
                    if !slot.sleep_forever && !saturated && slot.sleep_until_tick <= self.ticks =>
                {
                    slot.state = TaskState::Ready;
                    slot.wait_ticks = 0;
                }
                TaskState::Ready => {
                    slot.wait_ticks = slot.wait_ticks.saturating_add(1);
                    if slot.wait_ticks % AGING_INTERVAL_TICKS == 0 && slot.effective_priority > 0 {
                        slot.effective_priority -= 1;
                    }
                }
                _ => {}
            }
        }
    }

    /// Should the shell reschedule at the next safe point? True
    /// when the current slice expired or a strictly more urgent
    /// task is ready.
    pub fn need_resched(&self) -> bool {
        let Some(cur) = self.current else {
            return self
                .tasks
                .iter()
                .flatten()
                .any(|t| t.state == TaskState::Ready);
        };
        let Some(cur_task) = self.task(cur) else {
            return true;
        };
        if cur_task.state != TaskState::Running || cur_task.slice_remaining == 0 {
            return true;
        }
        self.tasks.iter().flatten().any(|t| {
            t.state == TaskState::Ready && t.effective_priority < cur_task.effective_priority
        })
    }

    /// Choose the next task to run and make it current. The
    /// previous running task (if still runnable) returns to Ready.
    /// Round-robin within the winning priority: the search starts
    /// after the last picked task, so equal-priority tasks rotate
    /// instead of the first slot winning forever.
    pub fn pick_next(&mut self) -> Option<TaskId> {
        // Best (lowest) effective priority among Ready + Running.
        let mut best: Option<u8> = None;
        for t in self.tasks.iter().flatten() {
            if matches!(t.state, TaskState::Ready | TaskState::Running) {
                best = Some(match best {
                    None => t.effective_priority,
                    Some(b) => b.min(t.effective_priority),
                });
            }
        }
        let Some(best) = best else {
            // Nothing runnable: no current task (a stale exited/
            // blocked current would let sleep/block resurrect it).
            self.current = None;
            return None;
        };
        let start = self.last_picked.map(|id| id.slot + 1).unwrap_or(0);
        let mut chosen = None;
        for k in 0..N {
            let i = (start + k) % N;
            if let Some(t) = &self.tasks[i] {
                if matches!(t.state, TaskState::Ready | TaskState::Running)
                    && t.effective_priority == best
                {
                    chosen = Some(i);
                    break;
                }
            }
        }
        let chosen_slot = chosen?;
        let chosen = self.id_of(chosen_slot);
        if let Some(cur) = self.current {
            if cur != chosen {
                if let Some(t) = self.tasks[cur.slot].as_mut() {
                    if t.state == TaskState::Running {
                        t.state = TaskState::Ready;
                        t.wait_ticks = 0;
                    }
                }
            }
        }
        let t = self.tasks[chosen_slot].as_mut().unwrap();
        if t.slice_remaining == 0 || self.current != Some(chosen) {
            t.slice_remaining = Task::quantum(t.base_priority);
        }
        t.state = TaskState::Running;
        t.effective_priority = t.base_priority;
        t.wait_ticks = 0;
        // Re-picking the running task is not a switch-in.
        if self.current != Some(chosen) {
            t.switches_in = t.switches_in.saturating_add(1);
            self.total_switches = self.total_switches.saturating_add(1);
        }
        self.current = Some(chosen);
        self.last_picked = Some(chosen);
        Some(chosen)
    }

    /// Current task voluntarily gives up the CPU.
    pub fn yield_current(&mut self) -> Option<TaskId> {
        // No running current task: nothing yielded, so do not
        // pick a task and report it as the yield result.
        let cur = self.current?;
        match self.tasks[cur.slot].as_mut() {
            Some(t) if t.state == TaskState::Running => t.slice_remaining = 0,
            _ => return None,
        }
        self.pick_next()
    }

    /// Current task sleeps for `ticks` ticks (at least 1).
    pub fn sleep_current(&mut self, ticks: u64) -> Result<Option<TaskId>, SchedError> {
        let cur = self.current.ok_or(SchedError::NoCurrentTask)?;
        let deadline = self.ticks.checked_add(ticks.max(1));
        let t = self.tasks[cur.slot]
            .as_mut()
            .ok_or(SchedError::InvalidTask)?;
        if t.state != TaskState::Running {
            return Err(SchedError::InvalidTask);
        }
        t.state = TaskState::Sleeping;
        // Overflowed deadline sleeps until explicit wake, not
        // until the saturated u64::MAX tick (next tick).
        t.sleep_forever = deadline.is_none();
        t.sleep_until_tick = deadline.unwrap_or(u64::MAX);
        Ok(self.pick_next())
    }

    pub fn block_current(&mut self) -> Result<Option<TaskId>, SchedError> {
        let cur = self.current.ok_or(SchedError::NoCurrentTask)?;
        let t = self.tasks[cur.slot]
            .as_mut()
            .ok_or(SchedError::InvalidTask)?;
        if t.state != TaskState::Running {
            return Err(SchedError::InvalidTask);
        }
        t.state = TaskState::Blocked;
        Ok(self.pick_next())
    }

    pub fn wake(&mut self, id: TaskId) -> Result<(), SchedError> {
        let t = self.task_mut(id).ok_or(SchedError::InvalidTask)?;
        match t.state {
            TaskState::Blocked | TaskState::Sleeping => {
                t.state = TaskState::Ready;
                t.wait_ticks = 0;
                // No stale deadline may outlive the wake.
                t.sleep_forever = false;
                t.sleep_until_tick = 0;
                Ok(())
            }
            TaskState::Ready | TaskState::Running => Ok(()),
            // Waking an exited task must not report success.
            TaskState::Exited => Err(SchedError::InvalidTask),
        }
    }

    pub fn exit_current(&mut self) -> Result<Option<TaskId>, SchedError> {
        let cur = self.current.ok_or(SchedError::NoCurrentTask)?;
        let t = self.tasks[cur.slot]
            .as_mut()
            .ok_or(SchedError::InvalidTask)?;
        if t.state != TaskState::Running {
            return Err(SchedError::InvalidTask);
        }
        t.state = TaskState::Exited;
        Ok(self.pick_next())
    }

    /// Terminate a task that is not current (or is): used when a
    /// user process faults — the faulting process is current, but
    /// the shell may also reap a blocked one. If it was current
    /// (or nothing is current yet), pick the next task like
    /// `exit_current`; otherwise the current task keeps running.
    pub fn kill(&mut self, id: TaskId) -> Result<Option<TaskId>, SchedError> {
        let was_current = self.current == Some(id);
        let t = self.task_mut(id).ok_or(SchedError::InvalidTask)?;
        if t.state == TaskState::Exited {
            return Err(SchedError::InvalidTask);
        }
        t.state = TaskState::Exited;
        if was_current || self.current.is_none() {
            Ok(self.pick_next())
        } else {
            Ok(self.current)
        }
    }

    /// True when every spawned task except `except` (typically the
    /// idle task) has exited.
    pub fn all_exited_except(&self, except: TaskId) -> bool {
        // The excepted task (idle) must exist and be alive:
        // an empty table, a bogus id, or a dead idle reporting
        // "all done" is a false completion for the shell loop.
        match self.task(except) {
            Some(t) if matches!(t.state, TaskState::Ready | TaskState::Running) => {}
            _ => return false,
        }
        self.tasks.iter().enumerate().all(|(i, t)| {
            i == except.slot || t.as_ref().is_none_or(|t| t.state == TaskState::Exited)
        })
    }

    /// Free an exited task's slot explicitly.
    pub fn reap(&mut self, id: TaskId) -> Result<(), SchedError> {
        match self.task(id) {
            Some(t) if t.state == TaskState::Exited => {}
            _ => return Err(SchedError::InvalidTask),
        }
        self.tasks[id.slot] = None;
        if self.last_picked == Some(id) {
            self.last_picked = None;
        }
        if self.current == Some(id) {
            self.current = None;
        }
        Ok(())
    }

    pub fn runnable_count(&self) -> usize {
        self.tasks
            .iter()
            .flatten()
            .filter(|t| matches!(t.state, TaskState::Ready | TaskState::Running))
            .count()
    }
}

impl<const N: usize> Default for Scheduler<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_same_priority() {
        let mut s = Scheduler::<8>::new();
        let a = s.spawn("a", 3).unwrap();
        let b = s.spawn("b", 3).unwrap();
        let c = s.spawn("c", 3).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.yield_current(), Some(b));
        assert_eq!(s.yield_current(), Some(c));
        assert_eq!(s.yield_current(), Some(a));
        assert_eq!(s.task(a).unwrap().switches_in, 2);
    }

    #[test]
    fn higher_priority_wins_and_idle_is_last() {
        let mut s = Scheduler::<8>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let low = s.spawn("low", 5).unwrap();
        let high = s.spawn("high", 1).unwrap();
        assert_eq!(s.pick_next(), Some(high));
        // High blocks: low runs; low sleeps: idle runs.
        assert_eq!(s.block_current().unwrap(), Some(low));
        assert_eq!(s.sleep_current(10).unwrap(), Some(idle));
        // Wake high: need_resched (more urgent than idle).
        s.wake(high).unwrap();
        assert!(s.need_resched());
        assert_eq!(s.pick_next(), Some(high));
    }

    #[test]
    fn sleep_wakes_on_deadline() {
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.sleep_current(5).unwrap(), Some(idle));
        for _ in 0..4 {
            s.tick();
            assert_eq!(s.task(a).unwrap().state, TaskState::Sleeping);
        }
        s.tick();
        assert_eq!(s.task(a).unwrap().state, TaskState::Ready);
        assert_eq!(s.pick_next(), Some(a));
    }

    #[test]
    fn slice_expiry_requests_resched() {
        let mut s = Scheduler::<4>::new();
        let a = s.spawn("a", 0).unwrap(); // quantum 2
        let _b = s.spawn("b", 0).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert!(!s.need_resched());
        s.tick();
        s.tick();
        assert!(s.need_resched());
        assert_eq!(s.task(a).unwrap().runtime_ticks, 2);
    }

    #[test]
    fn aging_prevents_starvation() {
        let mut s = Scheduler::<4>::new();
        let high = s.spawn("high", 0).unwrap();
        let low = s.spawn("low", 7).unwrap();
        assert_eq!(s.pick_next(), Some(high));
        // High keeps the CPU; low ages one level per interval.
        for _ in 0..(AGING_INTERVAL_TICKS * 7) {
            s.tick();
            // Simulate high yielding and immediately winning again
            // while it is strictly more urgent.
            if s.task(low).unwrap().effective_priority > 0 {
                assert_eq!(s.yield_current(), Some(high));
            }
        }
        assert_eq!(s.task(low).unwrap().effective_priority, 0);
        // Now equal urgency: round-robin gives low its turn.
        assert_eq!(s.yield_current(), Some(low));
    }

    #[test]
    fn exit_and_table_limits() {
        let mut s = Scheduler::<2>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.spawn("x", 2), Err(SchedError::TableFull));
        assert_eq!(s.spawn("x", 99), Err(SchedError::InvalidPriority));
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.exit_current().unwrap(), Some(idle));
        assert!(s.all_exited_except(idle));
        assert_eq!(s.runnable_count(), 1);
    }

    #[test]
    fn timer_preempts_busy_tasks_without_yield() {
        // The preemption contract the IRQ path relies on: two busy
        // equal-priority tasks that never yield alternate purely on
        // tick() + need_resched() + pick_next().
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 0).unwrap(); // quantum 2 ticks
        let b = s.spawn("b", 0).unwrap();
        s.set_current(idle).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        let mut sequence = [idle; 6];
        for slot in sequence.iter_mut() {
            *slot = s.current().unwrap();
            // Busy-wait a full quantum; no yield anywhere.
            while !s.need_resched() {
                s.tick();
            }
            s.pick_next();
        }
        assert_eq!(sequence, [a, b, a, b, a, b]);
        assert!(s.task(a).unwrap().runtime_ticks >= 6);
        assert!(s.task(b).unwrap().runtime_ticks >= 6);
        // Killing the current (faulting) task picks the survivor;
        // killing the survivor falls back to idle.
        let cur = s.current().unwrap();
        let other = if cur == a { b } else { a };
        assert_eq!(s.kill(cur).unwrap(), Some(other));
        assert_eq!(s.kill(other).unwrap(), Some(idle));
        assert!(s.all_exited_except(idle));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn sleep_huge_ticks_saturates_not_wraps() {
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        s.tick();
        assert_eq!(s.sleep_current(u64::MAX).unwrap(), Some(idle));
        s.tick();
        assert_eq!(s.task(a).unwrap().state, TaskState::Sleeping);
    }
    #[test]
    fn exited_current_cleared_and_not_resurrected() {
        let mut s = Scheduler::<4>::new();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.exit_current().unwrap(), None);
        assert_eq!(s.current(), None);
        assert!(s.sleep_current(5).is_err());
        assert_eq!(s.task(a).unwrap().state, TaskState::Exited);
    }
    #[test]
    fn set_current_demotes_previous_and_rejects_exited() {
        let mut s = Scheduler::<4>::new();
        let a = s.spawn("a", 2).unwrap();
        let b = s.spawn("b", 2).unwrap();
        s.set_current(a).unwrap();
        s.set_current(b).unwrap();
        assert_eq!(s.task(a).unwrap().state, TaskState::Ready);
        assert_eq!(s.runnable_count(), 2);
        s.kill(b).unwrap();
        assert!(s.set_current(b).is_err());
        // Double-kill / wake-exited are errors, not silent success.
        assert!(s.kill(b).is_err());
        assert!(s.wake(b).is_err());
    }
    #[test]
    fn set_current_rejects_sleeping_and_blocked() {
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        s.sleep_current(100).unwrap();
        assert!(s.set_current(a).is_err());
        assert_eq!(s.current(), Some(idle));
        assert!(s.spawn("", 2).is_err());
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    use super::*;

    #[test]
    fn all_exited_except_requires_a_live_except_task() {
        // An empty table, a bogus id, or an exited idle task all
        // used to report "everything else exited" — the shell
        // loop breaks on that as successful completion.
        let s = Scheduler::<4>::new();
        assert!(!s.all_exited_except(TaskId::from_raw_parts(0, 1)));
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert!(!s.all_exited_except(TaskId::from_raw_parts(99, 1)));
        assert_eq!(s.pick_next(), Some(a));
        s.exit_current().unwrap();
        assert!(s.all_exited_except(idle));
        // Idle itself dead: not a clean completion.
        s.kill(idle).unwrap();
        assert!(!s.all_exited_except(idle));
    }

    #[test]
    fn sleep_at_tick_saturation_does_not_wake_immediately() {
        // ticks saturates at u64::MAX; a sleeper whose deadline
        // saturated to MAX used to wake on the very next tick
        // because sleep_until <= ticks was already true.
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        s.ticks = u64::MAX;
        assert_eq!(s.sleep_current(1000).unwrap(), Some(idle));
        s.tick();
        assert_eq!(s.task(a).unwrap().state, TaskState::Sleeping);
        s.tick();
        assert_eq!(s.task(a).unwrap().state, TaskState::Sleeping);
    }

    #[test]
    fn repick_and_yield_accounting_is_honest() {
        let mut s = Scheduler::<4>::new();
        // Yield with no current task must not pick one and
        // report it as the yield result.
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.yield_current(), None);
        assert_eq!(s.current(), None);
        // Re-picking the running task is not a switch-in.
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.task(a).unwrap().switches_in, 1);
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.task(a).unwrap().switches_in, 1);
        assert_eq!(s.total_switches(), 1);
    }

    #[test]
    fn hostile_task_names_rejected() {
        let mut s = Scheduler::<4>::new();
        assert!(s.spawn("evil\nFAKE DONE", 2).is_err());
        assert!(s.spawn("ok-name_1", 2).is_ok());
    }

    #[test]
    fn seeded_scheduler_ops_keep_invariants() {
        let mut state = 0xABCD_EF01_2345_6789u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = Scheduler::<8>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        s.set_current(idle).unwrap();
        let names = ["t0", "t1", "t2", "t3", "t4", "t5", "t6"];
        for name in names {
            let _ = s.spawn(name, (next() % 8) as u8);
        }
        for _ in 0..6000 {
            match next() % 8 {
                0 => s.tick(),
                1 => {
                    let _ = s.pick_next();
                }
                2 => {
                    let _ = s.yield_current();
                }
                3 => {
                    let _ = s.sleep_current(next() % 20);
                }
                4 => {
                    let _ = s.block_current();
                }
                5 => {
                    let _ = s.wake(TaskId::from_raw_parts((next() % 10) as usize, 1));
                }
                6 => {
                    let _ = s.kill(TaskId::from_raw_parts((next() % 10) as usize, 1));
                }
                _ => {
                    let _ = s.need_resched();
                }
            }
            // Exactly the current task (if any) is Running, and a
            // current task is always Running.
            let running = (0..8)
                .filter(|&i| {
                    s.task(s.id_of(i))
                        .is_some_and(|t| t.state == TaskState::Running)
                })
                .count();
            match s.current() {
                Some(cur) => {
                    assert_eq!(running, 1);
                    assert_eq!(s.task(cur).unwrap().state, TaskState::Running);
                }
                None => assert_eq!(running, 0),
            }
            for i in 0..8 {
                if let Some(t) = s.task(s.id_of(i)) {
                    assert!(t.base_priority < PRIORITY_LEVELS);
                    assert!(t.effective_priority <= t.base_priority);
                }
            }
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn set_current_resets_aged_priority_and_slice() {
        let mut s = Scheduler::<4>::new();
        let hi = s.spawn("hi", 0).unwrap();
        let lo = s.spawn("lo", 7).unwrap();
        s.set_current(hi).unwrap();
        // Age lo while hi runs (aging boosts effective priority).
        for _ in 0..200 {
            s.tick();
        }
        assert!(s.task(lo).unwrap().effective_priority < 7);
        s.set_current(lo).unwrap();
        let t = s.task(lo).unwrap();
        assert_eq!(t.effective_priority, 7);
        assert_eq!(t.wait_ticks, 0);
        assert_eq!(t.slice_remaining, Task::quantum(7));
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_blank_names_and_wake_clears_sleep_state() {
        let mut s = Scheduler::<4>::new();
        assert!(s.spawn("   ", 2).is_err(), "blank task name");
        assert!(s.spawn(" x", 2).is_err(), "leading-space task name");
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        s.tick();
        assert_eq!(s.sleep_current(u64::MAX).unwrap(), Some(idle));
        assert!(s.task(a).unwrap().sleep_forever);
        s.wake(a).unwrap();
        let t = s.task(a).unwrap();
        assert_eq!(t.state, TaskState::Ready);
        assert!(!t.sleep_forever, "stale sleep_forever after wake");
        assert_eq!(t.sleep_until_tick, 0);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_spawn_prefers_fresh_slot_over_exited_reuse() {
        // Immediately reusing an exited task's slot churns the
        // shell's per-slot state while fresh slots sit empty,
        // and last_picked then points at the new task so
        // round-robin skips it first. (Stale-id ABA itself is
        // closed by generation-tagged TaskIds, proof13.)
        let mut s = Scheduler::<8>::new();
        let a = s.spawn("a", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.exit_current().unwrap(), None);
        let c = s.spawn("c", 2).unwrap();
        let d = s.spawn("d", 2).unwrap();
        assert_ne!(
            c, a,
            "fresh slots exist; exited slot must not be reused yet"
        );
        assert_eq!(s.pick_next(), Some(c));
        assert_eq!(s.yield_current(), Some(d));
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_stale_task_id_cannot_name_recycled_slot() {
        // Fill the table, exit a, spawn c into a's slot: a stale
        // id for a must not wake/kill/inspect c (slot ABA).
        let mut s = Scheduler::<2>::new();
        let a = s.spawn("a", 2).unwrap();
        let b = s.spawn("b", 2).unwrap();
        assert_eq!(s.pick_next(), Some(a));
        assert_eq!(s.exit_current().unwrap(), Some(b));
        let c = s.spawn("c", 2).unwrap();
        assert_ne!(c, a, "recycled slot reissued the stale TaskId");
        assert!(s.task(a).is_none(), "stale id inspects the new task");
        assert!(s.wake(a).is_err(), "stale id wakes the new task");
        assert!(s.kill(a).is_err(), "stale id kills the new task");
        assert!(s.reap(a).is_err(), "stale id reaps the new task");
        assert_eq!(s.task(c).unwrap().name, "c");
        // Reap + respawn cycles keep generations distinct.
        assert_eq!(s.pick_next(), Some(c));
        s.exit_current().unwrap();
        s.reap(c).unwrap();
        let d = s.spawn("d", 2).unwrap();
        assert_ne!(d, c);
        assert!(s.task(c).is_none());
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_duplicate_live_task_name_rejected() {
        // Task names are the log/shell identity: two live tasks
        // named "idle" make all_exited_except and fault logs
        // ambiguous about which task they mean.
        let mut s = Scheduler::<4>::new();
        let idle = s.spawn("idle", PRIORITY_IDLE).unwrap();
        assert_eq!(s.spawn("idle", 3), Err(SchedError::InvalidTask));
        // Once the first has exited, the name is free again.
        s.set_current(idle).unwrap();
        s.exit_current().unwrap();
        assert!(s.spawn("idle", PRIORITY_IDLE).is_ok());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_duplicate_live_task_name_case_insensitive() {
        // Task names are the log/shell identity; "Idle" and
        // "idle" live at once make fault logs ambiguous
        // (driver registry already treats names this way).
        let mut s = Scheduler::<4>::new();
        s.spawn("Idle", PRIORITY_IDLE).unwrap();
        assert_eq!(s.spawn("idle", 3), Err(SchedError::InvalidTask));
    }
}
