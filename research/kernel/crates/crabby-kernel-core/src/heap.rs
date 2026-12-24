//! Kernel heap, subset implementation: a boundary-tag free-block
//! allocator over a caller-provided byte arena.
//!
//! Design (full rationale in `../../docs/SCHED_HEAP.md`):
//!
//! * The allocator logic is *offset-based and safe*: it operates on
//!   `&mut [u8]` and returns offsets, so it is host-tested here
//!   under `#![forbid(unsafe_code)]`. The hardware shell owns the
//!   one unsafe step (turning arena base + offset into a pointer)
//!   and the locking policy. This is the same core/shell split as
//!   PCI enumeration.
//! * Blocks tile the arena exactly: 32-byte header (magic, state,
//!   total size, requested size) + payload, sizes rounded to 16.
//!   Allocation is first-fit over the physical block chain with
//!   splitting; free marks the block and coalesces adjacent free
//!   blocks in one scan. That is O(blocks) per operation — fine
//!   for early boot and driver probe paths, and deliberately not
//!   the final design: size-class caches / slab for hot paths and
//!   a buddy frame allocator underneath are the documented next
//!   rungs, not silently assumed here.
//! * Alignment up to 4096 (page-aligned DMA-adjacent buffers) is
//!   supported by aligning the payload inside the block and
//!   storing the header delta in the word before the payload.
//! * Corruption is detected, not trusted: magic + bounds + state
//!   are validated on free and on `validate()`, double-free and
//!   wild offsets are errors, and a failed validation is a boot
//!   log event, never a silent continue. There are no redzones or
//!   quarantines in this subset; overflow of a payload into the
//!   next header is caught at the next operation on that block,
//!   not at the write. Stated plainly so nobody over-trusts it.
//! * No `GlobalAlloc` wiring yet: `alloc` crate adoption needs an
//!   IRQ-safe lock, an OOM policy, and a decision about which
//!   subsystems may allocate at all (deny-by-default, like driver
//!   capabilities). Until then callers allocate explicitly through
//!   the shell wrapper and handle `None`.

const MAGIC: u32 = 0x4352_4142; // "CRAB"
const HEADER: usize = 32;
const MIN_BLOCK: usize = HEADER + 16;
const STATE_FREE: u32 = 0;
const STATE_USED: u32 = 1;
pub const MAX_ALIGN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapError {
    InvalidSize,
    InvalidAlign,
    /// Offset does not name a live allocation (wild or double free).
    InvalidFree,
    /// A block header failed validation (magic/bounds/state).
    Corrupt {
        block_offset: usize,
    },
    ArenaTooSmall,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeapStats {
    pub arena_bytes: usize,
    pub used_blocks: usize,
    pub free_blocks: usize,
    /// Sum of requested payload sizes of live allocations.
    pub live_payload_bytes: usize,
    /// Bytes in free blocks (including their headers).
    pub free_bytes: usize,
    pub largest_free_block: usize,
    pub allocations: u64,
    pub frees: u64,
    pub peak_live_payload_bytes: usize,
}

pub struct Heap<'a> {
    arena: &'a mut [u8],
    allocations: u64,
    frees: u64,
    live_payload: usize,
    peak_live_payload: usize,
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

impl<'a> Heap<'a> {
    /// Initialize an arena as one free block. Arena length is
    /// rounded down to a 16-byte multiple; the tail bytes (if any)
    /// are unused.
    pub fn new(arena: &'a mut [u8]) -> Result<Self, HeapError> {
        let len = arena.len() & !0xF;
        if len < MIN_BLOCK {
            return Err(HeapError::ArenaTooSmall);
        }
        let mut heap = Heap {
            arena,
            allocations: 0,
            frees: 0,
            live_payload: 0,
            peak_live_payload: 0,
        };
        heap.write_header(0, STATE_FREE, len, 0);
        Ok(heap)
    }

    pub fn arena_len(&self) -> usize {
        self.arena.len() & !0xF
    }

    fn read_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.arena[off..off + 4].try_into().unwrap())
    }
    fn read_u64(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.arena[off..off + 8].try_into().unwrap())
    }
    fn write_u32(&mut self, off: usize, v: u32) {
        self.arena[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(&mut self, off: usize, v: u64) {
        self.arena[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn write_header(&mut self, block: usize, state: u32, total: usize, requested: usize) {
        self.write_u32(block, MAGIC);
        self.write_u32(block + 4, state);
        self.write_u64(block + 8, total as u64);
        self.write_u64(block + 16, requested as u64);
        // Bytes 24..32 double as the header-delta word for a payload
        // at block+HEADER; zeroed here, set by alloc.
        self.write_u64(block + 24, 0);
    }

    /// (state, total, requested) if the header at `block` is sane.
    fn header(&self, block: usize) -> Result<(u32, usize, usize), HeapError> {
        if block
            .checked_add(HEADER)
            .is_none_or(|e| e > self.arena_len())
            || self.read_u32(block) != MAGIC
        {
            return Err(HeapError::Corrupt {
                block_offset: block,
            });
        }
        let state = self.read_u32(block + 4);
        // try_from, not `as`: on a 32-bit target a forged total
        // of 2^32+48 would truncate to a plausible 48.
        let total = usize::try_from(self.read_u64(block + 8)).unwrap_or(usize::MAX);
        let requested = usize::try_from(self.read_u64(block + 16)).unwrap_or(usize::MAX);
        if (state != STATE_FREE && state != STATE_USED)
            || total < MIN_BLOCK
            || !total.is_multiple_of(16)
            // Checked: a corrupt total near usize::MAX must be
            // Corrupt, not a wrapping/panicking addition.
            || block.checked_add(total).is_none_or(|e| e > self.arena_len())
            // Requested payload can never exceed the block; a
            // corrupt value would underflow live_payload on free
            // and overflow stats in validate().
            || requested > total - HEADER
            || (state == STATE_FREE && requested != 0)
            // A free block's delta word is zeroed by
            // write_header; a stale delta is corruption.
            || (state == STATE_FREE && self.read_u64(block + 24) != 0)
            // alloc refuses size 0: a used block requesting
            // nothing was forged, not allocated.
            || (state == STATE_USED && requested == 0)
            // A used block's delta word must name a payload that
            // fits: requested alone can overstate live bytes when
            // alignment padding eats into the block.
            || (state == STATE_USED && {
                let delta =
                    usize::try_from(self.read_u64(block + 24)).unwrap_or(usize::MAX);
                delta < HEADER
                    // Padding of 1..=7 is impossible: alloc
                    // steps past it so the delta word cannot
                    // straddle the header. Padding past one
                    // max-alignment period is likewise forged.
                    || (HEADER + 1..HEADER + 8).contains(&delta)
                    || delta > HEADER + MAX_ALIGN + 7
                    || delta
                        .checked_add(requested)
                        .is_none_or(|e| e > total)
            })
        {
            return Err(HeapError::Corrupt {
                block_offset: block,
            });
        }
        Ok((state, total, requested))
    }

    /// Allocate `size` bytes with `align` alignment; returns the
    /// payload offset into the arena, or `None` on OOM (a normal,
    /// handled outcome — early boot must degrade, not panic, when
    /// a driver asks for more than the arena holds).
    pub fn alloc(&mut self, size: usize, align: usize) -> Result<Option<usize>, HeapError> {
        // Fail closed on a corrupt chain even when an early
        // free hole would fit: handing out memory from a heap
        // validate()/free() refuse masks the corruption.
        self.validate()?;
        if size == 0 {
            return Err(HeapError::InvalidSize);
        }
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(HeapError::InvalidAlign);
        }
        if size > self.arena_len() {
            return Ok(None); // can never fit; also bounds align_up
        }
        let align = align.max(16);
        let mut block = 0usize;
        while block < self.arena_len() {
            let (state, total, _) = self.header(block)?;
            if state == STATE_FREE {
                // Align the payload *address*, not just its offset:
                // the arena base need not be align-aligned, and a
                // page-aligned DMA buffer at a misaligned address
                // is not page-aligned.
                let start = block + HEADER;
                let addr = (self.arena.as_ptr() as usize).wrapping_add(start);
                let mut payload = start + ((align - (addr % align)) % align);
                // Padding of 1..=7 puts the pre-payload delta word
                // (payload-8) partially over the header delta word
                // (block+24), corrupting both: the allocation
                // could never be freed. Step one more alignment
                // period so payload-block is 32 or >= 40.
                if (1..8).contains(&(payload - start)) {
                    payload += align;
                }
                if let Some(end) = payload.checked_add(size) {
                    let needed = align_up(end - block, 16).max(MIN_BLOCK);
                    if needed <= total {
                        let (used_total, split) = if total - needed >= MIN_BLOCK {
                            (needed, true)
                        } else {
                            (total, false)
                        };
                        self.write_header(block, STATE_USED, used_total, size);
                        // Payload delta also in the header word
                        // (bytes 24..32): free() requires the
                        // presented payload to match it exactly,
                        // so a forged delta word inside the
                        // payload cannot free an interior offset.
                        self.write_u64(block + 24, (payload - block) as u64);
                        // Delta word immediately before the payload.
                        // When payload == block+HEADER this lands in
                        // header bytes 24..32, reserved for it.
                        self.write_u64(payload - 8, (payload - block) as u64);
                        if split {
                            self.write_header(
                                block + used_total,
                                STATE_FREE,
                                total - used_total,
                                0,
                            );
                        }
                        self.allocations = self.allocations.saturating_add(1);
                        self.live_payload = self.live_payload.saturating_add(size);
                        self.peak_live_payload = self.peak_live_payload.max(self.live_payload);
                        return Ok(Some(payload));
                    }
                }
            }
            block += total;
        }
        Ok(None)
    }

    pub fn alloc_zeroed(&mut self, size: usize, align: usize) -> Result<Option<usize>, HeapError> {
        match self.alloc(size, align)? {
            Some(off) => {
                self.arena[off..off + size].fill(0);
                Ok(Some(off))
            }
            None => Ok(None),
        }
    }

    /// Is `block` a real block boundary in the chain? The header
    /// shape checks alone cannot tell: payload bytes are
    /// driver-controlled, so a forged header planted inside a live
    /// payload passes every shape check. Only the chain walk
    /// distinguishes a boundary from interior bytes.
    fn is_block_boundary(&self, block: usize) -> bool {
        let mut cur = 0usize;
        while cur < self.arena_len() {
            if cur == block {
                return true;
            }
            match self.header(cur) {
                Ok((_, total, _)) => cur += total,
                Err(_) => return false,
            }
        }
        false
    }

    /// Free a payload offset previously returned by `alloc`.
    /// Double-free and wild offsets are errors and leave the heap
    /// unchanged (validation happens before any mutation).
    pub fn free(&mut self, payload: usize) -> Result<(), HeapError> {
        if payload < HEADER || payload >= self.arena_len() {
            return Err(HeapError::InvalidFree);
        }
        let delta = usize::try_from(self.read_u64(payload - 8)).unwrap_or(usize::MAX);
        if delta < HEADER || delta > payload {
            return Err(HeapError::InvalidFree);
        }
        let block = payload - delta;
        if !self.is_block_boundary(block) {
            return Err(HeapError::InvalidFree);
        }
        let (state, total, requested) = self.header(block).map_err(|_| HeapError::InvalidFree)?;
        if state != STATE_USED {
            return Err(HeapError::InvalidFree); // double free
        }
        // The payload must be exactly where alloc put it, per
        // the header's own delta word — any interior offset,
        // even with a forged pre-payload delta and a forged
        // header inside the payload, is rejected (boundary walk
        // above).
        if usize::try_from(self.read_u64(block + 24)).unwrap_or(usize::MAX) != delta
            || payload >= block + total
            || payload
                .checked_add(requested)
                .is_none_or(|e| e > block + total)
        {
            return Err(HeapError::InvalidFree);
        }
        // Pre-validate the whole chain: coalesce() after the
        // mutation could otherwise fail on a corrupt neighbour
        // and report an error for a free that already happened
        // (retry would then be a double free).
        self.validate()?;
        self.write_header(block, STATE_FREE, total, 0);
        self.frees = self.frees.saturating_add(1);
        self.live_payload = self.live_payload.saturating_sub(requested);
        self.coalesce()?;
        Ok(())
    }

    fn coalesce(&mut self) -> Result<(), HeapError> {
        let mut block = 0usize;
        while block < self.arena_len() {
            let (state, total, _) = self.header(block)?;
            if state == STATE_FREE && block + total < self.arena_len() {
                let next = block + total;
                let (next_state, next_total, _) = self.header(next)?;
                if next_state == STATE_FREE {
                    self.write_header(block, STATE_FREE, total + next_total, 0);
                    continue; // try to merge further at same block
                }
            }
            block += total;
        }
        Ok(())
    }

    /// Walk every block, verifying the tiling invariant. Cheap
    /// enough to run after heap self-tests and in debug boots.
    pub fn validate(&self) -> Result<HeapStats, HeapError> {
        let mut stats = HeapStats {
            arena_bytes: self.arena_len(),
            allocations: self.allocations,
            frees: self.frees,
            peak_live_payload_bytes: self.peak_live_payload,
            ..HeapStats::default()
        };
        let mut block = 0usize;
        while block < self.arena_len() {
            let (state, total, requested) = self.header(block)?;
            if state == STATE_USED {
                stats.used_blocks += 1;
                stats.live_payload_bytes += requested;
            } else {
                stats.free_blocks += 1;
                stats.free_bytes += total;
                stats.largest_free_block = stats.largest_free_block.max(total);
            }
            block += total;
        }
        if block != self.arena_len() {
            return Err(HeapError::Corrupt {
                block_offset: block,
            });
        }
        // Cross-check the walk against the allocator's own
        // accounting: a forged header (shrunk requested, a
        // free block flipped used) passes shape checks but
        // disagrees with allocations/frees/live_payload.
        let live_blocks = self.allocations.checked_sub(self.frees);
        if stats.live_payload_bytes != self.live_payload
            || live_blocks.is_none_or(|n| n != stats.used_blocks as u64)
        {
            return Err(HeapError::Corrupt { block_offset: 0 });
        }
        Ok(stats)
    }

    /// Mutable access to a live allocation's payload (host tests and
    /// the shell's zeroing/canary checks; the shell normally hands
    /// out raw pointers instead).
    pub fn payload_mut(&mut self, payload: usize, size: usize) -> Option<&mut [u8]> {
        // Same fail-closed rule as alloc/free: a corrupt chain
        // exposes no payload, even a well-formed early one.
        self.validate().ok()?;
        // Only a live allocation's exact payload, up to its
        // requested size: an arbitrary offset would let callers
        // rewrite block headers / other allocations through this
        // accessor, bypassing every free()/validate() check.
        if payload < HEADER || payload >= self.arena_len() {
            return None;
        }
        let delta = usize::try_from(self.read_u64(payload - 8)).ok()?;
        if delta < HEADER || delta > payload {
            return None;
        }
        let block = payload - delta;
        if !self.is_block_boundary(block) {
            return None;
        }
        let (state, total, requested) = self.header(block).ok()?;
        if state != STATE_USED
            || usize::try_from(self.read_u64(block + 24)).unwrap_or(usize::MAX) != delta
            || size > requested
            || payload.checked_add(size).is_none_or(|e| e > block + total)
        {
            return None;
        }
        let end = payload.checked_add(size)?;
        self.arena.get_mut(payload..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_free_coalesce_reuses_arena() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(100, 16).unwrap().unwrap();
        let b = heap.alloc(200, 16).unwrap().unwrap();
        let c = heap.alloc(300, 16).unwrap().unwrap();
        assert!(a < b && b < c);
        heap.free(b).unwrap();
        // First-fit reuses the hole for a smaller request.
        let d = heap.alloc(50, 16).unwrap().unwrap();
        assert_eq!(d, b);
        heap.free(a).unwrap();
        heap.free(c).unwrap();
        heap.free(d).unwrap();
        let stats = heap.validate().unwrap();
        assert_eq!(stats.used_blocks, 0);
        assert_eq!(stats.free_blocks, 1); // fully coalesced
        assert_eq!(stats.largest_free_block, 4096);
        assert_eq!(stats.live_payload_bytes, 0);
        assert_eq!(stats.allocations, 4);
        assert_eq!(stats.frees, 4);
    }

    #[test]
    fn alignment_including_page() {
        let mut arena = [0u8; 16384];
        let arena_addr = arena.as_ptr() as usize;
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(24, 16).unwrap().unwrap();
        let page = heap.alloc(4096, 4096).unwrap().unwrap();
        // Address alignment, not offset alignment.
        assert_eq!((arena_addr + page) % 4096, 0);
        let b = heap.alloc(64, 64).unwrap().unwrap();
        assert_eq!((arena_addr + b) % 64, 0);
        heap.free(page).unwrap();
        heap.free(a).unwrap();
        heap.free(b).unwrap();
        assert_eq!(heap.validate().unwrap().free_blocks, 1);
    }

    #[test]
    fn oom_is_none_not_panic_and_heap_survives() {
        let mut arena = [0u8; 1024];
        let mut heap = Heap::new(&mut arena).unwrap();
        assert_eq!(heap.alloc(4096, 16).unwrap(), None);
        let a = heap.alloc(900, 16).unwrap().unwrap();
        assert_eq!(heap.alloc(900, 16).unwrap(), None);
        heap.free(a).unwrap();
        assert!(heap.alloc(900, 16).unwrap().is_some());
    }

    #[test]
    fn double_free_and_wild_free_rejected() {
        let mut arena = [0u8; 2048];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(128, 16).unwrap().unwrap();
        heap.free(a).unwrap();
        assert_eq!(heap.free(a), Err(HeapError::InvalidFree));
        assert_eq!(heap.free(0), Err(HeapError::InvalidFree));
        assert_eq!(heap.free(999_999), Err(HeapError::InvalidFree));
        // Heap still usable after rejected frees.
        assert!(heap.alloc(128, 16).unwrap().is_some());
        heap.validate().unwrap();
    }

    #[test]
    fn invalid_requests_rejected() {
        let mut arena = [0u8; 2048];
        let mut heap = Heap::new(&mut arena).unwrap();
        assert_eq!(heap.alloc(0, 16), Err(HeapError::InvalidSize));
        assert_eq!(heap.alloc(16, 3), Err(HeapError::InvalidAlign));
        assert_eq!(heap.alloc(16, 8192), Err(HeapError::InvalidAlign));
        assert!(matches!(
            Heap::new(&mut [0u8; 16]),
            Err(HeapError::ArenaTooSmall)
        ));
    }

    #[test]
    fn corruption_is_detected() {
        let mut arena = [0u8; 2048];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        // Simulate a payload overflow scribbling the next header.
        heap.payload_mut(a, 64).unwrap().fill(0xAA);
        // Payload offset depends on arena-address alignment; the
        // next block starts at the 16-rounded end of this payload.
        let next_header = align_up(a + 64, 16);
        heap.arena[next_header] = 0xFF;
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
    }

    #[test]
    fn zeroed_and_stats() {
        let mut arena = [0xFFu8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc_zeroed(256, 16).unwrap().unwrap();
        assert!(heap.payload_mut(a, 256).unwrap().iter().all(|&b| b == 0));
        let stats = heap.validate().unwrap();
        assert_eq!(stats.live_payload_bytes, 256);
        assert_eq!(stats.peak_live_payload_bytes, 256);
        assert_eq!(stats.used_blocks, 1);
    }

    #[test]
    fn fragmentation_first_fit() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let mut offs = [0usize; 8];
        for o in offs.iter_mut() {
            *o = heap.alloc(400, 16).unwrap().unwrap();
        }
        // Free every other block: no contiguous 800-byte hole.
        for i in (0..8).step_by(2) {
            heap.free(offs[i]).unwrap();
        }
        assert_eq!(heap.alloc(800, 16).unwrap(), None);
        assert!(heap.alloc(300, 16).unwrap().is_some());
        let stats = heap.validate().unwrap();
        assert!(stats.free_blocks >= 3);
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test]
    fn huge_alloc_and_payload_mut_overflow() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        assert_eq!(heap.alloc(usize::MAX - 64, 16).unwrap(), None);
        assert!(heap.payload_mut(usize::MAX - 10, 100).is_none());
        heap.validate().unwrap();
    }
    #[test]
    fn corrupt_total_wrapping_rejected_not_panic() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        // Second block header: total crafted so block+total wraps.
        let next = align_up(a + 64, 16);
        heap.write_u64(next + 8, u64::MAX - 15);
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
    }
    #[test]
    fn corrupt_requested_rejected() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        heap.write_u64(16, u64::MAX); // requested field of block 0
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
        assert!(heap.free(a).is_err());
    }
    #[test]
    fn interior_free_with_forged_delta_rejected() {
        // Slack in block (remainder < MIN_BLOCK) + forged delta
        // word inside the payload naming an interior offset.
        let mut arena2 = [0u8; 176];
        let mut heap = Heap::new(&mut arena2).unwrap();
        let a = heap.alloc(100, 16).unwrap().unwrap();
        // Interior candidate a+32: forge its pre-payload delta word
        // (at a+24) to name block 0, as if it were a real payload.
        heap.payload_mut(a, 100).unwrap()[24..32].copy_from_slice(&((a + 32) as u64).to_le_bytes());
        assert_eq!(heap.free(a + 32), Err(HeapError::InvalidFree));
        heap.free(a).unwrap();
        heap.validate().unwrap();
    }
    #[test]
    fn payload_mut_only_live_exact_payload() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        assert!(heap.payload_mut(a, 64).is_some());
        assert!(heap.payload_mut(a, 65).is_none()); // past requested
        assert!(heap.payload_mut(0, 32).is_none()); // block header
        assert!(heap.payload_mut(a + 16, 16).is_none()); // interior
        heap.free(a).unwrap();
        assert!(heap.payload_mut(a, 64).is_none()); // freed block
    }
    #[test]
    fn free_with_corrupt_neighbour_mutates_nothing() {
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        let next = align_up(a + 64, 16);
        heap.arena[next] = 0xFF; // corrupt next block's magic
        assert!(heap.free(a).is_err());
        // Still allocated: freeing again reports the same
        // corruption, not a double-free of a half-freed block.
        assert!(matches!(heap.free(a), Err(HeapError::Corrupt { .. })));
    }
}

#[cfg(test)]
mod hostile_round3_tests {
    use super::*;
    #[test]
    fn alignment_is_of_payload_address_not_offset() {
        // Arena slice starting 16 bytes into a buffer: a 4096-aligned
        // allocation must return an offset whose *address* is aligned,
        // and free() must accept the offset alloc returned.
        let mut backing = [0u8; 32768];
        let base = backing.as_mut_ptr() as usize;
        // Choose a slice start congruent to 16 (mod 4096).
        let skip = (16 + 4096 - (base % 4096)) % 4096;
        let arena = &mut backing[skip..skip + 16384];
        let arena_addr = arena.as_ptr() as usize;
        assert_eq!(arena_addr % 4096, 16);
        let mut heap = Heap::new(arena).unwrap();
        let page = heap.alloc(4096, 4096).unwrap().unwrap();
        assert_eq!((arena_addr + page) % 4096, 0);
        heap.free(page).unwrap();
        heap.validate().unwrap();
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;

    #[test]
    fn forged_header_inside_payload_cannot_free_or_expose_interior() {
        // Payload bytes are driver-controlled: a fake block header
        // planted inside a live payload plus a forged pre-payload
        // delta must not turn an interior offset into a freeable /
        // readable allocation spanning the arena.
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let p = heap.alloc(512, 16).unwrap().unwrap();
        let q = p + 128; // interior offset, claimed payload
        let delta = p; // block 0, so payload delta == p
        {
            let buf = heap.payload_mut(p, 512).unwrap();
            // Fake header at q - delta == 128 (absolute), i.e.
            // payload offset 128 - p.
            let h = 128 - p;
            buf[h..h + 4].copy_from_slice(&MAGIC.to_le_bytes());
            buf[h + 4..h + 8].copy_from_slice(&STATE_USED.to_le_bytes());
            buf[h + 8..h + 16].copy_from_slice(&3968u64.to_le_bytes());
            buf[h + 16..h + 24].copy_from_slice(&3900u64.to_le_bytes());
            buf[h + 24..h + 32].copy_from_slice(&(delta as u64).to_le_bytes());
            // Forged pre-payload delta word at q - 8.
            let d = q - 8 - p;
            buf[d..d + 8].copy_from_slice(&(delta as u64).to_le_bytes());
        }
        assert!(heap.payload_mut(q, 3900).is_none());
        assert_eq!(heap.free(q), Err(HeapError::InvalidFree));
        // The real allocation is untouched and still freeable once.
        heap.validate().unwrap();
        heap.free(p).unwrap();
        assert_eq!(heap.free(p), Err(HeapError::InvalidFree));
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_validate_cross_checks_counters_and_header_shape() {
        // Forged requested size smaller than the live payload:
        // header shape passes, but validate must notice the
        // accounting no longer agrees with the counters.
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(128, 16).unwrap().unwrap();
        heap.write_u64(16, 64); // requested field of block 0
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
        let _ = a;
        // Used block with requested == 0 (alloc refuses size 0).
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let _a = heap.alloc(128, 16).unwrap().unwrap();
        heap.write_u64(16, 0);
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
        // Free block carrying a stale delta word.
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        heap.write_u64(24, 32);
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
        // Delta in the impossible 33..40 window (alloc steps
        // past it so the delta word cannot straddle the header).
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let _a = heap.alloc(128, 16).unwrap().unwrap();
        heap.write_u64(24, 36);
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_alloc_and_payload_mut_refuse_corrupt_chain() {
        // Seeded: alloc first-fit returned a payload from an early
        // free block and payload_mut exposed a live payload even
        // when a later block header was corrupt; free()/validate()
        // refused the same heap. Corruption must fail closed on
        // every entry point, not only on free.
        let mut arena = [0u8; 4096];
        let mut heap = Heap::new(&mut arena).unwrap();
        let a = heap.alloc(64, 16).unwrap().unwrap();
        let b = heap.alloc(64, 16).unwrap().unwrap();
        heap.free(a).unwrap(); // early free hole alloc would reuse
        let next = align_up(b + 64, 16);
        heap.arena[next] = 0xFF; // corrupt free neighbour magic
        let a = b;
        assert!(matches!(heap.validate(), Err(HeapError::Corrupt { .. })));
        assert!(
            heap.alloc(32, 16).is_err(),
            "alloc succeeded on corrupt heap"
        );
        assert!(
            heap.payload_mut(a, 64).is_none(),
            "payload exposed on corrupt heap"
        );
    }
}
