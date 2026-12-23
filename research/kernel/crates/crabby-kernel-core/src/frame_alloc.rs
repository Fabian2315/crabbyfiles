//! Buddy physical-frame allocator with explicit memory reclaim.
//!
//! The bump allocator in [`crate::memmap`] is enough to get page
//! tables and stacks built, but it can never give a frame back, and
//! it cannot promise a physically contiguous, naturally aligned run
//! (the boot crate currently fakes contiguity by allocating frames
//! one at a time and checking they happen to be adjacent). This
//! module is the allocator that replaces it once wired into the boot
//! path: a classic binary buddy allocator over one power-of-two span
//! of 4 KiB frames.
//!
//! Design constraints, matching the rest of this crate:
//!
//! * `no_std`, allocation-free, `forbid(unsafe_code)`. The buddy tree
//!   metadata (2 state bits plus a 5-bit subtree-maximum-free-order
//!   summary per tree node) lives in caller-provided storage
//!   (`&mut [u64]`), because at the point a kernel needs a frame
//!   allocator it cannot allocate its own metadata, and writing free
//!   lists into the frames themselves would need raw pointers. The
//!   caller decides where the storage lives (a static array in BSS is
//!   the expected early-boot answer).
//! * Host-testable: every operation is pure arithmetic over the
//!   metadata words, so the fragmentation/coalescing behaviour is
//!   unit-tested on the host. Nothing here has been boot-tested yet;
//!   the boot crate still uses the bump allocator. See
//!   `../../docs/FRAME_ALLOC.md` for what is proven vs. not.
//!
//! Honest limitations of this slice:
//!
//! * **One span.** The allocator manages a single naturally aligned
//!   power-of-two span carved from the largest suitable memory-map
//!   region. RAM in other regions is not managed (the bump allocator
//!   does walk every usable region, so wiring this in as a wholesale
//!   replacement needs either a forest of spans or a span+holes
//!   layout; that is follow-up work, not done here).
//! * **No locking.** Single-CPU prototype; interrupt-context
//!   allocation would need a lock or a per-CPU cache first.
//! * **Metadata cost** is 7 bits per tree node, i.e. roughly 14 bits
//!   per managed frame (~0.04% of RAM): a 256 MiB span (order 16)
//!   needs 112 KiB of storage, a 1 GiB span (order 18, the maximum)
//!   needs 448 KiB. The summary is what makes `allocate`'s
//!   first-fit search O(MAX_ORDER) instead of a tree walk.

use crate::memmap::{align_up, MemoryKind, MemoryRegion, LOW_MEMORY_RESERVE_END, PAGE_SIZE};

/// Largest buddy order: a block of `2^MAX_ORDER` frames = 1 GiB.
/// Larger spans need a forest of allocators, not a bigger tree.
pub const MAX_ORDER: u32 = 18;

/// Cap on memory-map regions [`BuddyFrameAllocator::from_regions`]
/// will scan. Span selection is O(orders x regions); a hostile
/// or unsanitized map past this is refused (`NoSuitableRegion`)
/// rather than scanned unboundedly. Sanitized firmware maps
/// merge to far fewer entries; callers with more must merge
/// first (see [`crate::memmap::sanitize`]).
pub const MAX_MEMORY_REGIONS: usize = 4096;

/// Words of 2-bit node states for a span of `2^order` frames.
const fn state_words(order: u32) -> usize {
    let nodes = (1usize << (order + 1)) - 1;
    nodes.div_ceil(32)
}

/// Number of `u64` storage words needed to manage a span of
/// `2^order` frames: 2-bit node states followed by a 5-bit
/// per-node summary of the largest free block order in that
/// node's subtree (stored as order+1, 0 = none). The summary
/// guides `allocate` straight to the first-fit block in
/// O(MAX_ORDER) node visits; without it a fragmented tree
/// makes the left-first search visit O(tree nodes).
/// Returns 0 for `order > MAX_ORDER`.
pub const fn storage_words(order: u32) -> usize {
    if order > MAX_ORDER {
        return 0;
    }
    let nodes = (1usize << (order + 1)) - 1;
    state_words(order) + (nodes * 5).div_ceil(64)
}

/// Which memory-map kinds the caller asserts are safe to reclaim.
///
/// Reclaiming is a *caller assertion*, not something this module can
/// verify: `ReclaimableAfterBoot` regions (Loader/BootServices
/// code+data) are only safe once `ExitBootServices` has succeeded
/// **and** everything the kernel still needs (its own image, the
/// memory-map buffer, boot info) has been copied out of them;
/// `AcpiReclaimable` regions are only safe once ACPI tables have
/// been parsed and copied. Getting that ordering wrong corrupts the
/// kernel image, so both default to off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReclaimPolicy {
    pub reclaim_after_boot: bool,
    pub reclaim_acpi: bool,
}

impl ReclaimPolicy {
    fn includes(&self, kind: MemoryKind) -> bool {
        match kind {
            MemoryKind::Usable => true,
            MemoryKind::ReclaimableAfterBoot => self.reclaim_after_boot,
            MemoryKind::AcpiReclaimable => self.reclaim_acpi,
            MemoryKind::ReservedRuntime | MemoryKind::Mmio | MemoryKind::Reserved => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuddyError {
    /// Order above [`MAX_ORDER`].
    OrderTooLarge { order: u32 },
    /// Caller storage smaller than [`storage_words`] for the span.
    StorageTooSmall { needed_words: usize },
    /// Span base is not aligned to the span size, so block alignment
    /// guarantees (e.g. for DMA) would not hold.
    BaseMisaligned { base: u64 },
    /// Span starts inside the low-memory reserve (null page,
    /// real-mode leftovers, firmware data): handing those frames
    /// out would alias memory the boot path still owns. The
    /// `from_regions` path never selects them; the explicit-span
    /// path must refuse them too.
    BelowLowMemoryReserve { base: u64 },
    /// No region can hold an aligned span of at least one frame.
    NoSuitableRegion,
    /// `reserve_range` overlapped a live allocation.
    ReserveOverlapsAllocation { start: u64 },
    /// Span ends past the 52-bit physical address limit
    /// (paging::ADDR_MASK): its frames cannot be mapped.
    SpanBeyondPhysical { base: u64 },
    /// `reserve_range` start+len wraps the address space.
    ReserveRangeWraps { start: u64, len: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeError {
    /// Address is not 4 KiB aligned, or not aligned to the block
    /// size implied by `order`.
    Misaligned { addr: u64 },
    /// Address (or the whole block) lies outside the managed span.
    OutOfSpan { addr: u64 },
    /// The block is not currently allocated as one block of this
    /// order: double free, freeing a sub-block of a larger
    /// allocation, freeing reserved frames, or freeing memory that
    /// was never allocated. All are caller bugs; none mutate state.
    NotAllocated { addr: u64 },
    /// Order above the span order.
    OrderTooLarge { order: u32 },
}

// Node states, 2 bits each in the storage words.
const FREE: u64 = 0;
const SPLIT: u64 = 1;
const ALLOCATED: u64 = 2;
const RESERVED: u64 = 3;

/// A buddy allocator over `[base, base + 2^order * PAGE_SIZE)`.
#[derive(Debug)]
pub struct BuddyFrameAllocator<'a> {
    base: u64,
    order: u32,
    /// Caller storage: 2-bit node states (heap indexing: node
    /// 0 is the root, children of `i` are `2i+1` and `2i+2`),
    /// then the 5-bit subtree-max summaries.
    bits: &'a mut [u64],
    /// Maximal free blocks per order, maintained on every state
    /// transition. This is what bounds the scans: feasibility,
    /// `largest_free_order`, and accounting are O(MAX_ORDER),
    /// not O(tree nodes) per call — a failing `allocate` retry
    /// loop or an accounting poll cannot be made to walk
    /// 524k nodes a time at MAX_ORDER.
    free_blocks: [u32; (MAX_ORDER + 1) as usize],
    allocated: u64,
    /// Test-only count of tree nodes visited by the most recent
    /// `allocate` search: the observable worst-case bound.
    #[cfg(test)]
    alloc_visits: usize,
}

impl<'a> BuddyFrameAllocator<'a> {
    /// Create an allocator over an explicit span. `base` must be
    /// aligned to the span size. All frames start free; use
    /// [`Self::reserve_range`] to carve out holes (framebuffer,
    /// kernel image, MMIO) before allocating.
    pub fn new(storage: &'a mut [u64], base: u64, order: u32) -> Result<Self, BuddyError> {
        if order > MAX_ORDER {
            return Err(BuddyError::OrderTooLarge { order });
        }
        let needed = storage_words(order);
        if storage.len() < needed {
            return Err(BuddyError::StorageTooSmall {
                needed_words: needed,
            });
        }
        if base < LOW_MEMORY_RESERVE_END {
            return Err(BuddyError::BelowLowMemoryReserve { base });
        }
        let span_bytes = PAGE_SIZE << order;
        if !base.is_multiple_of(span_bytes) {
            return Err(BuddyError::BaseMisaligned { base });
        }
        // Span end must be representable and physical: a span
        // ending exactly at 2^64 would wrap every end
        // computation to 0, and frames at/past 2^52 cannot be
        // encoded in a page-table entry.
        if base
            .checked_add(span_bytes)
            .is_none_or(|end| end > (1 << 52))
        {
            return Err(BuddyError::SpanBeyondPhysical { base });
        }
        let bits = &mut storage[..needed];
        bits.fill(0); // every node FREE, summaries empty
        let mut free_blocks = [0u32; (MAX_ORDER + 1) as usize];
        free_blocks[order as usize] = 1; // the root block
        let mut alloc = BuddyFrameAllocator {
            base,
            order,
            bits,
            free_blocks,
            allocated: 0,
            #[cfg(test)]
            alloc_visits: 0,
        };
        alloc.set_summary(0, Some(order));
        Ok(alloc)
    }

    /// Carve the largest aligned span (up to `max_order`) out of the
    /// sanitized memory map and reserve every part of that span the
    /// map does not vouch for.
    ///
    /// The span is chosen inside a single included region (see
    /// [`ReclaimPolicy`]); frames below
    /// [`LOW_MEMORY_RESERVE_END`] are never included. Because the
    /// span lies inside one included region, no hole-reservation
    /// pass is needed for map coverage — but callers must still
    /// [`Self::reserve_range`] anything *inside* that region the map
    /// does not know about (e.g. a framebuffer the firmware placed
    /// in conventional memory, or the kernel image if reclaiming
    /// LoaderData).
    ///
    /// `regions` must already be sanitized
    /// ([`crate::memmap::sanitize`]). The span order is also capped
    /// by what `storage` can hold, so a caller can pass a fixed
    /// static array and get the largest span that fits both the map
    /// and the metadata budget.
    pub fn from_regions(
        storage: &'a mut [u64],
        regions: &[MemoryRegion],
        max_order: u32,
        policy: ReclaimPolicy,
    ) -> Result<Self, BuddyError> {
        if max_order > MAX_ORDER {
            return Err(BuddyError::OrderTooLarge { order: max_order });
        }
        if storage.len() < storage_words(0) {
            return Err(BuddyError::StorageTooSmall {
                needed_words: storage_words(0),
            });
        }
        if regions.len() > MAX_MEMORY_REGIONS {
            return Err(BuddyError::NoSuitableRegion);
        }
        // Enforce the sanitized precondition cheaply: sorted by
        // start, no wrapping region, and no included region
        // overlapping an excluded one. Without this a span carved
        // from a usable region could cover MMIO/reserved memory
        // an overlapping excluded region was warning about.
        {
            let mut included_end = 0u64;
            let mut excluded_end = 0u64;
            let mut prev_start = 0u64;
            for (i, r) in regions.iter().enumerate() {
                if i > 0 && r.start < prev_start {
                    return Err(BuddyError::NoSuitableRegion);
                }
                prev_start = r.start;
                if r.len == 0 {
                    continue;
                }
                if r.start.checked_add(r.len).is_none() {
                    return Err(BuddyError::NoSuitableRegion);
                }
                if policy.includes(r.kind) {
                    if excluded_end > r.start {
                        return Err(BuddyError::NoSuitableRegion);
                    }
                    included_end = included_end.max(r.end());
                } else {
                    if included_end > r.start {
                        return Err(BuddyError::NoSuitableRegion);
                    }
                    excluded_end = excluded_end.max(r.end());
                }
            }
        }
        let max_order = (0..=max_order)
            .rev()
            .find(|&o| storage_words(o) <= storage.len())
            .unwrap_or(0); // storage_words(0) fits, checked above
                           // Largest order first; within an order, the lowest base, so
                           // the choice is deterministic for a given map.
        for order in (0..=max_order).rev() {
            let span_bytes = PAGE_SIZE << order;
            let mut best: Option<u64> = None;
            for r in regions.iter().filter(|r| policy.includes(r.kind)) {
                // Unsanitized overflow region: r.end() saturates,
                // which would make a wrapping span look contained.
                if r.start.checked_add(r.len).is_none() {
                    continue;
                }
                let start = align_up(r.start.max(LOW_MEMORY_RESERVE_END), span_bytes);
                if start
                    .checked_add(span_bytes)
                    .is_some_and(|end| end <= r.end() && end <= (1 << 52))
                {
                    best = Some(best.map_or(start, |b| b.min(start)));
                }
            }
            if let Some(base) = best {
                return Self::new(storage, base, order);
            }
        }
        Err(BuddyError::NoSuitableRegion)
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn order(&self) -> u32 {
        self.order
    }

    pub fn total_frames(&self) -> u64 {
        1u64 << self.order
    }

    // --- tree helpers -------------------------------------------------

    fn node_order(&self, node: usize) -> u32 {
        // Level of `node` is floor(log2(node+1)); root is level 0.
        let level = usize::BITS - 1 - (node + 1).leading_zeros();
        self.order - level
    }

    fn node_offset_frames(&self, node: usize) -> u64 {
        let level = usize::BITS - 1 - (node + 1).leading_zeros();
        let index_in_level = (node + 1) - (1usize << level);
        (index_in_level as u64) << self.node_order(node)
    }

    fn state(&self, node: usize) -> u64 {
        (self.bits[node / 32] >> ((node % 32) * 2)) & 0b11
    }

    /// Is `node` a maximal free block (counted in
    /// `free_blocks`)? Descendants of a FREE/RESERVED/ALLOCATED
    /// node hold stale states and never count.
    fn is_counted_free(&self, node: usize) -> bool {
        self.state(node) == FREE && (node == 0 || self.state((node - 1) / 2) == SPLIT)
    }

    fn adjust_free(&mut self, node: usize, delta: i64) {
        let slot = &mut self.free_blocks[self.node_order(node) as usize];
        *slot = slot.saturating_add_signed(delta as i32);
    }

    /// Subtract every counted free block strictly below `node`
    /// (used when a SPLIT node collapses to FREE/RESERVED and
    /// its whole subtree becomes stale at once).
    fn subtract_subtree_free(&mut self, node: usize) {
        if self.node_order(node) == 0 {
            return;
        }
        for child in [2 * node + 1, 2 * node + 2] {
            match self.state(child) {
                FREE => self.adjust_free(child, -1),
                SPLIT => self.subtract_subtree_free(child),
                _ => {}
            }
        }
    }

    /// Largest free block order in `node`'s subtree, from the
    /// maintained summary. Descendants of a non-SPLIT node
    /// hold stale summaries and are never consulted: a FREE
    /// node's summary is its own order, ALLOCATED/RESERVED
    /// have none, SPLIT takes the max of its children.
    fn subtree_max(&self, node: usize) -> Option<u32> {
        let bit = node * 5;
        let word = state_words(self.order) + bit / 64;
        let shift = bit % 64;
        let mut value = (self.bits[word] >> shift) & 0b1_1111;
        if shift > 59 {
            value |= (self.bits[word + 1] << (64 - shift)) & 0b1_1111;
        }
        if value == 0 {
            None
        } else {
            Some(value as u32 - 1)
        }
    }

    fn set_summary(&mut self, node: usize, max: Option<u32>) {
        let value = max.map_or(0, |o| o as u64 + 1);
        let bit = node * 5;
        let word = state_words(self.order) + bit / 64;
        let shift = bit % 64;
        self.bits[word] =
            (self.bits[word] & !(0b1_1111u64 << shift)) | ((value << shift) & (0b1_1111 << shift));
        if shift > 59 {
            let hi_bits = shift - 59;
            let mask = (1u64 << hi_bits) - 1;
            self.bits[word + 1] = (self.bits[word + 1] & !mask) | ((value >> (64 - shift)) & mask);
        }
    }

    /// Recompute `node`'s summary from its state/children and
    /// propagate to ancestors while values change: O(depth).
    fn refresh_summaries(&mut self, node: usize) {
        let mut node = node;
        loop {
            let want = match self.state(node) {
                FREE => Some(self.node_order(node)),
                SPLIT if self.node_order(node) > 0 => {
                    let left = self.subtree_max(2 * node + 1);
                    let right = self.subtree_max(2 * node + 2);
                    left.max(right)
                }
                _ => None,
            };
            if self.subtree_max(node) == want {
                return;
            }
            self.set_summary(node, want);
            if node == 0 {
                return;
            }
            node = (node - 1) / 2;
        }
    }

    fn set_state(&mut self, node: usize, state: u64) {
        let old = self.state(node);
        if old == state {
            // A stale descendant re-marked FREE/SPLIT by a
            // split must still refresh its summary: the state
            // bits alone do not prove the summary is current.
            self.refresh_summaries(node);
            return;
        }
        // Maintain free_blocks/allocated around the transition.
        // Only `node` and (when it enters/leaves SPLIT) its
        // counted descendants can change maximality.
        if old == SPLIT && state != SPLIT {
            self.subtract_subtree_free(node);
        } else {
            if self.is_counted_free(node) {
                self.adjust_free(node, -1);
            }
            if state == SPLIT && self.node_order(node) > 0 {
                // Children become maximal if FREE (they were
                // stale under the old non-SPLIT state).
                for child in [2 * node + 1, 2 * node + 2] {
                    if self.state(child) == FREE {
                        self.adjust_free(child, 1);
                    }
                }
            }
        }
        let frames = 1u64 << self.node_order(node);
        if old == ALLOCATED {
            self.allocated = self.allocated.saturating_sub(frames);
        }
        if state == ALLOCATED {
            self.allocated = self.allocated.saturating_add(frames);
        }
        let shift = (node % 32) * 2;
        self.bits[node / 32] = (self.bits[node / 32] & !(0b11u64 << shift)) | (state << shift);
        if self.is_counted_free(node) {
            self.adjust_free(node, 1);
        }
        self.refresh_summaries(node);
    }

    /// Node index for the block starting at frame offset `offset`
    /// with the given order. Caller guarantees alignment/range.
    fn node_at(&self, offset_frames: u64, order: u32) -> usize {
        let level = self.order - order;
        ((1usize << level) - 1) + (offset_frames >> order) as usize
    }

    // --- allocation ---------------------------------------------------

    /// Allocate one block of `2^order` contiguous frames. The
    /// returned physical address is aligned to the block size.
    /// Returns `None` if no free block of that order exists
    /// (exhaustion or fragmentation); a failed allocation does not
    /// fragment the tree further.
    pub fn allocate(&mut self, order: u32) -> Option<u64> {
        if order > self.order {
            return None;
        }
        // O(MAX_ORDER) feasibility from the maintained counts:
        // a doomed allocation (exhaustion/fragmentation) must
        // not walk the tree, so retrying it is cheap and it
        // splits nothing on its way down.
        if self.free_blocks[order as usize..].iter().all(|&n| n == 0) {
            return None;
        }
        #[cfg(test)]
        {
            self.alloc_visits = 0;
        }
        let node = self.alloc_from(0, order)?;
        Some(self.base + self.node_offset_frames(node) * PAGE_SIZE)
    }

    /// Allocate at least `frames` contiguous frames (rounded up to a
    /// power of two). Returns the base address and the order
    /// actually allocated, which is what [`Self::free`] needs.
    pub fn allocate_frames(&mut self, frames: u64) -> Option<(u64, u32)> {
        if frames == 0 {
            return None;
        }
        // checked: next_power_of_two panics above 2^63.
        let order = frames.checked_next_power_of_two()?.trailing_zeros();
        self.allocate(order).map(|addr| (addr, order))
    }

    /// Guided first-fit descent: at a SPLIT node, go left iff
    /// the left subtree's summary proves a block of `order`
    /// exists there, else right. That is exactly the block a
    /// left-first tree walk would find (lowest address), in
    /// O(MAX_ORDER) node visits on any fragmentation pattern
    /// instead of O(tree nodes) when the only fitting block
    /// sits at the far right of a fragmented tree.
    fn alloc_from(&mut self, node: usize, order: u32) -> Option<usize> {
        #[cfg(test)]
        {
            self.alloc_visits += 1;
        }
        match self.state(node) {
            FREE => {
                if self.node_order(node) < order {
                    None // free, but too small for this request
                } else if self.node_order(node) == order {
                    self.set_state(node, ALLOCATED);
                    Some(node)
                } else {
                    // Split and take from the left (lowest
                    // address) child: both children are free
                    // blocks of order-1 >= order.
                    self.set_state(node, SPLIT);
                    self.set_state(2 * node + 1, FREE);
                    self.set_state(2 * node + 2, FREE);
                    self.alloc_from(2 * node + 1, order)
                }
            }
            SPLIT => {
                let left = 2 * node + 1;
                if self.subtree_max(left).is_some_and(|m| m >= order) {
                    self.alloc_from(left, order)
                } else if self.subtree_max(left + 1).is_some_and(|m| m >= order) {
                    self.alloc_from(left + 1, order)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Free a block previously returned by [`Self::allocate`] with
    /// the same order. Coalesces with its buddy when the buddy is
    /// entirely free. Invalid frees are errors and mutate nothing.
    pub fn free(&mut self, addr: u64, order: u32) -> Result<(), FreeError> {
        if order > self.order {
            return Err(FreeError::OrderTooLarge { order });
        }
        let block_bytes = PAGE_SIZE << order;
        if !addr.is_multiple_of(block_bytes) {
            return Err(FreeError::Misaligned { addr });
        }
        let span_bytes = PAGE_SIZE << self.order;
        if addr < self.base || addr - self.base >= span_bytes {
            return Err(FreeError::OutOfSpan { addr });
        }
        let offset = (addr - self.base) / PAGE_SIZE;
        let mut node = self.node_at(offset, order);
        if self.state(node) != ALLOCATED {
            return Err(FreeError::NotAllocated { addr });
        }
        self.set_state(node, FREE);
        // Coalesce upward while the buddy is entirely free.
        while node > 0 {
            let parent = (node - 1) / 2;
            let buddy = if node % 2 == 1 { node + 1 } else { node - 1 };
            if self.state(buddy) != FREE {
                break;
            }
            self.set_state(parent, FREE);
            node = parent;
        }
        Ok(())
    }

    /// Mark `[start, start+len)` as never allocatable (framebuffer,
    /// kernel image, MMIO hole inside the span). The range is
    /// rounded outward to frame boundaries and clipped to the span;
    /// ranges entirely outside the span are a no-op. Reserving over
    /// a live allocation is an error and changes nothing.
    pub fn reserve_range(&mut self, start: u64, len: u64) -> Result<(), BuddyError> {
        if len == 0 {
            return Ok(());
        }
        // A wrapping range is refused, not saturated into
        // reserving to the span end (or succeeding as a no-op
        // outside it): the caller believes specific frames are
        // protected.
        let Some(range_end) = start.checked_add(len) else {
            return Err(BuddyError::ReserveRangeWraps { start, len });
        };
        let span_end = self.base + (PAGE_SIZE << self.order);
        let lo = start.max(self.base);
        let hi = range_end.min(span_end);
        if lo >= hi {
            return Ok(());
        }
        // Round outward to frames, relative to the span base (which
        // is span-aligned, hence frame-aligned).
        let first = (lo - self.base) / PAGE_SIZE;
        let last_excl = (hi - self.base).div_ceil(PAGE_SIZE);
        // Pre-check so an error leaves the tree untouched.
        if self.range_has_allocation(0, first, last_excl) {
            return Err(BuddyError::ReserveOverlapsAllocation { start: lo });
        }
        self.reserve_node(0, first, last_excl)
    }

    fn reserve_node(&mut self, node: usize, first: u64, last_excl: u64) -> Result<(), BuddyError> {
        let node_first = self.node_offset_frames(node);
        let node_last = node_first + (1u64 << self.node_order(node));
        if last_excl <= node_first || first >= node_last {
            return Ok(()); // no overlap
        }
        let state = self.state(node);
        if state == ALLOCATED {
            return Err(BuddyError::ReserveOverlapsAllocation {
                start: self.base + node_first * PAGE_SIZE,
            });
        }
        if first <= node_first && node_last <= last_excl {
            // Fully covered: reserve the whole subtree in one mark.
            // (Descendant states become stale but unreachable: every
            // walk stops at a non-SPLIT node.)
            if state == SPLIT && self.subtree_has_allocation(node) {
                return Err(BuddyError::ReserveOverlapsAllocation {
                    start: self.base + node_first * PAGE_SIZE,
                });
            }
            self.set_state(node, RESERVED);
            return Ok(());
        }
        // Partial overlap: must descend. A FREE node splits into two
        // FREE children; a RESERVED node is already fully reserved.
        match state {
            RESERVED => Ok(()),
            FREE | SPLIT => {
                if state == FREE {
                    self.set_state(2 * node + 1, FREE);
                    self.set_state(2 * node + 2, FREE);
                }
                self.set_state(node, SPLIT);
                self.reserve_node(2 * node + 1, first, last_excl)?;
                self.reserve_node(2 * node + 2, first, last_excl)?;
                // Propagate: both children reserved => reserved.
                if self.state(2 * node + 1) == RESERVED && self.state(2 * node + 2) == RESERVED {
                    self.set_state(node, RESERVED);
                }
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn range_has_allocation(&self, node: usize, first: u64, last_excl: u64) -> bool {
        let node_first = self.node_offset_frames(node);
        let node_last = node_first + (1u64 << self.node_order(node));
        if last_excl <= node_first || first >= node_last {
            return false;
        }
        match self.state(node) {
            ALLOCATED => true,
            SPLIT => {
                self.range_has_allocation(2 * node + 1, first, last_excl)
                    || self.range_has_allocation(2 * node + 2, first, last_excl)
            }
            _ => false,
        }
    }

    fn subtree_has_allocation(&self, node: usize) -> bool {
        match self.state(node) {
            ALLOCATED => true,
            SPLIT => {
                self.subtree_has_allocation(2 * node + 1)
                    || self.subtree_has_allocation(2 * node + 2)
            }
            _ => false,
        }
    }

    // --- accounting ---------------------------------------------------

    // Accounting reads the maintained counters: O(MAX_ORDER)
    // per call, safe to poll. (The tree walk this replaced was
    // O(nodes) — 524k at MAX_ORDER — per call.)
    pub fn free_frames(&self) -> u64 {
        self.free_blocks
            .iter()
            .enumerate()
            .map(|(order, &n)| (n as u64) << order)
            .sum()
    }

    pub fn allocated_frames(&self) -> u64 {
        self.allocated
    }

    pub fn reserved_frames(&self) -> u64 {
        // Every frame is exactly one of free/allocated/reserved.
        self.total_frames()
            .saturating_sub(self.free_frames())
            .saturating_sub(self.allocated)
    }

    /// Largest order that could currently be allocated, if any.
    /// This is the fragmentation gauge: free frames can be plentiful
    /// while this is `Some(0)`.
    pub fn largest_free_order(&self) -> Option<u32> {
        (0..=self.order)
            .rev()
            .find(|&o| self.free_blocks[o as usize] > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memmap::sanitize;

    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }

    // Order-4 span: 16 frames at 0x10_0000 (span-aligned).
    fn small() -> ([u64; 4], u64, u32) {
        ([0; 4], 0x10_0000, 4)
    }

    #[test]
    fn storage_sizing() {
        // State words + 5-bit summary words.
        assert_eq!(storage_words(0), 2); // 1 node: 1 + 1
        assert_eq!(storage_words(4), 4); // 31 nodes: 1 + 3
        assert_eq!(storage_words(5), 7); // 63 nodes: 2 + 5
        assert_eq!(storage_words(MAX_ORDER), 57_344); // 448 KiB
        assert_eq!(storage_words(MAX_ORDER + 1), 0);
    }

    #[test]
    fn new_rejects_bad_inputs() {
        let mut tiny = [0u64; 1];
        assert_eq!(
            BuddyFrameAllocator::new(&mut tiny, 0x10_0000, MAX_ORDER + 1).err(),
            Some(BuddyError::OrderTooLarge {
                order: MAX_ORDER + 1
            })
        );
        assert_eq!(
            BuddyFrameAllocator::new(&mut tiny, 0x10_0000, 10).err(),
            Some(BuddyError::StorageTooSmall {
                needed_words: storage_words(10)
            })
        );
        let mut buf = [0u64; 4];
        // Span is 64 KiB; base must be 64 KiB aligned.
        assert_eq!(
            BuddyFrameAllocator::new(&mut buf, 0x10_1000, 4).err(),
            Some(BuddyError::BaseMisaligned { base: 0x10_1000 })
        );
    }

    #[test]
    fn alloc_free_coalesce_roundtrip() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        assert_eq!(a.free_frames(), 16);
        let x = a.allocate(2).unwrap(); // 4 frames
        let y = a.allocate(2).unwrap();
        assert_eq!(x, base);
        assert_eq!(y, base + 4 * PAGE_SIZE);
        assert_eq!(a.allocated_frames(), 8);
        a.free(x, 2).unwrap();
        // Freed block is reused before untouched space (lowest first).
        assert_eq!(a.allocate(2), Some(x));
        a.free(x, 2).unwrap();
        a.free(y, 2).unwrap();
        // Buddies coalesced all the way: whole span allocatable.
        assert_eq!(a.largest_free_order(), Some(4));
        assert_eq!(a.allocate(4), Some(base));
        assert_eq!(a.allocate(0), None);
        a.free(base, 4).unwrap();
        assert_eq!(a.free_frames(), 16);
    }

    #[test]
    fn block_alignment_guaranteed() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        let _ = a.allocate(0).unwrap(); // occupy frame 0
        let big = a.allocate(3).unwrap(); // 8 frames = 32 KiB
        assert_eq!(big % (8 * PAGE_SIZE), 0);
        assert_eq!(big, base + 8 * PAGE_SIZE);
    }

    #[test]
    fn fragmentation_blocks_large_alloc_until_coalesced() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        let mut frames = [0u64; 16];
        for f in &mut frames {
            *f = a.allocate(0).unwrap();
        }
        assert_eq!(a.allocate(0), None);
        // Free every other frame: 8 free, but no adjacent pair.
        for f in frames.iter().step_by(2) {
            a.free(*f, 0).unwrap();
        }
        assert_eq!(a.free_frames(), 8);
        assert_eq!(a.largest_free_order(), Some(0));
        assert_eq!(a.allocate(1), None);
        // The failed allocation must not have fragmented anything.
        assert_eq!(a.free_frames(), 8);
        assert_eq!(a.largest_free_order(), Some(0));
        for f in frames.iter().skip(1).step_by(2) {
            a.free(*f, 0).unwrap();
        }
        assert_eq!(a.allocate(4), Some(base));
    }

    #[test]
    fn invalid_frees_are_errors_and_mutate_nothing() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        let x = a.allocate(2).unwrap();
        // Sub-block of a larger allocation.
        assert_eq!(a.free(x, 0), Err(FreeError::NotAllocated { addr: x }));
        // Never allocated.
        assert!(matches!(
            a.free(base + 8 * PAGE_SIZE, 0),
            Err(FreeError::NotAllocated { .. })
        ));
        // Misaligned for the order, and not frame-aligned at all.
        assert!(matches!(
            a.free(base + PAGE_SIZE, 2),
            Err(FreeError::Misaligned { .. })
        ));
        assert!(matches!(
            a.free(base + 1, 0),
            Err(FreeError::Misaligned { .. })
        ));
        // Outside the span (aligned, so not Misaligned).
        assert!(matches!(
            a.free(base + 16 * PAGE_SIZE, 0),
            Err(FreeError::OutOfSpan { .. })
        ));
        assert!(matches!(
            a.free(base - PAGE_SIZE, 0),
            Err(FreeError::OutOfSpan { .. })
        ));
        assert!(matches!(
            a.free(x, order + 1),
            Err(FreeError::OrderTooLarge { .. })
        ));
        // Real free, then double free.
        a.free(x, 2).unwrap();
        assert!(matches!(a.free(x, 2), Err(FreeError::NotAllocated { .. })));
        assert_eq!(a.free_frames(), 16);
    }

    #[test]
    fn reserve_range_carves_holes() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        // Reserve frames 4..6 (e.g. a framebuffer), unaligned len
        // rounds outward to whole frames: 0x1800 bytes => 2 frames.
        a.reserve_range(base + 4 * PAGE_SIZE, 0x1800).unwrap();
        assert_eq!(a.reserved_frames(), 2);
        assert_eq!(a.free_frames(), 14);
        // Reserved frames are never handed out.
        let mut got = [0u64; 14];
        for g in &mut got {
            *g = a.allocate(0).unwrap();
            assert!(!(base + 4 * PAGE_SIZE..base + 6 * PAGE_SIZE).contains(g));
        }
        assert_eq!(a.allocate(0), None);
        // Freeing a reserved frame is NotAllocated, not a free.
        assert!(matches!(
            a.free(base + 4 * PAGE_SIZE, 0),
            Err(FreeError::NotAllocated { .. })
        ));
        // Reserving outside the span is a no-op; reserving over a
        // live allocation is an error.
        a.reserve_range(0, 0x10_0000).unwrap();
        assert!(matches!(
            a.reserve_range(got[0], PAGE_SIZE),
            Err(BuddyError::ReserveOverlapsAllocation { .. })
        ));
    }

    #[test]
    fn allocate_frames_rounds_up() {
        let (mut buf, base, order) = small();
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        assert_eq!(a.allocate_frames(0), None);
        assert_eq!(a.allocate_frames(1), Some((base, 0)));
        let (addr, o) = a.allocate_frames(3).unwrap();
        assert_eq!(o, 2);
        assert_eq!(addr, base + 4 * PAGE_SIZE);
        a.free(addr, o).unwrap();
        assert_eq!(a.allocate_frames(17), None); // exceeds span
    }

    #[test]
    fn from_regions_picks_largest_aligned_span_above_low_memory() {
        // 3 MiB usable starting at 0: low 1 MiB is off limits, the
        // largest aligned span inside [1 MiB, 3 MiB) is 1 MiB at
        // 1 MiB (order 8) — a 2 MiB span would need 2 MiB alignment
        // and would end at 4 MiB.
        let mut regions = [
            region(0, 0x30_0000, MemoryKind::Usable),
            region(0x30_0000, 0x10_0000, MemoryKind::ReservedRuntime),
        ];
        let n = sanitize(&mut regions).unwrap();
        let mut buf = [0u64; 64];
        let a = BuddyFrameAllocator::from_regions(
            &mut buf,
            &regions[..n],
            MAX_ORDER,
            ReclaimPolicy::default(),
        )
        .unwrap();
        assert_eq!(a.base(), 0x10_0000);
        assert_eq!(a.order(), 8);
        assert_eq!(a.free_frames(), 256);
    }

    #[test]
    fn reclaim_policy_is_opt_in() {
        // Only reclaimable memory exists. Without the policy flags
        // there is nothing to allocate from; with them, the span
        // comes from the reclaimable region.
        let mut regions = [
            region(0x10_0000, 0x40_0000, MemoryKind::ReclaimableAfterBoot),
            region(0x50_0000, 0x10_0000, MemoryKind::AcpiReclaimable),
            region(0x60_0000, 0x10_0000, MemoryKind::Mmio),
        ];
        let n = sanitize(&mut regions).unwrap();
        let mut buf = [0u64; 128];
        assert_eq!(
            BuddyFrameAllocator::from_regions(
                &mut buf,
                &regions[..n],
                MAX_ORDER,
                ReclaimPolicy::default()
            )
            .err(),
            Some(BuddyError::NoSuitableRegion)
        );
        let policy = ReclaimPolicy {
            reclaim_after_boot: true,
            reclaim_acpi: false,
        };
        let a =
            BuddyFrameAllocator::from_regions(&mut buf, &regions[..n], MAX_ORDER, policy).unwrap();
        // The region is 4 MiB but starts at 1 MiB, so the largest
        // naturally aligned span inside it is 2 MiB at 2 MiB: the
        // alignment requirement is the price of block-alignment
        // guarantees, and it wastes the unaligned head/tail.
        assert_eq!(a.base(), 0x20_0000);
        assert_eq!(a.order(), 9);
    }

    #[test]
    fn from_regions_respects_max_order_and_storage() {
        let mut regions = [region(0x10_0000, 0x400_0000, MemoryKind::Usable)];
        let n = sanitize(&mut regions).unwrap();
        let mut buf = [0u64; 64];
        let a =
            BuddyFrameAllocator::from_regions(&mut buf, &regions[..n], 6, ReclaimPolicy::default())
                .unwrap();
        assert_eq!(a.order(), 6);
        // Four words of storage cap the span at order 4,
        // however much RAM the map offers.
        let mut tiny = [0u64; 4];
        let a = BuddyFrameAllocator::from_regions(
            &mut tiny,
            &regions[..n],
            10,
            ReclaimPolicy::default(),
        )
        .unwrap();
        assert_eq!(a.order(), 4);
        // Below the order-0 minimum is StorageTooSmall.
        let mut none: [u64; 1] = [0];
        assert!(matches!(
            BuddyFrameAllocator::from_regions(
                &mut none,
                &regions[..n],
                10,
                ReclaimPolicy::default()
            ),
            Err(BuddyError::StorageTooSmall { needed_words: 2 })
        ));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }
    #[test]
    fn allocate_frames_huge_does_not_panic() {
        let mut buf = [0u64; 4];
        let mut a = BuddyFrameAllocator::new(&mut buf, 0x10_0000, 4).unwrap();
        assert_eq!(a.allocate_frames(u64::MAX), None);
        assert_eq!(a.allocate_frames(1 << 63), None);
    }
    #[test]
    fn span_wrapping_address_space_rejected() {
        let mut buf = [0u64; 4];
        // Order-0 span at the last frame: end would wrap to 0.
        assert!(BuddyFrameAllocator::new(&mut buf, u64::MAX - 4095, 0).is_err());
    }
    #[test]
    fn from_regions_overflow_region_not_picked() {
        let regions = [MemoryRegion {
            start: u64::MAX - 0x1_0000,
            len: 0x10_0000,
            kind: MemoryKind::Usable,
        }];
        let mut buf = [0u64; 64];
        assert!(BuddyFrameAllocator::from_regions(
            &mut buf,
            &regions,
            MAX_ORDER,
            ReclaimPolicy::default()
        )
        .is_err());
    }
    #[test]
    fn from_regions_usable_overlapping_mmio_rejected() {
        // Unsanitized: the usable span would cover the MMIO hole.
        let regions = [
            region(0x10_0000, 0x100_0000, MemoryKind::Usable),
            region(0x20_0000, 0x10_0000, MemoryKind::Mmio),
        ];
        let mut buf = [0u64; 64];
        assert!(BuddyFrameAllocator::from_regions(
            &mut buf,
            &regions,
            MAX_ORDER,
            ReclaimPolicy::default()
        )
        .is_err());
    }
}

#[cfg(test)]
mod hostile_round4_tests {
    extern crate std;
    use super::*;
    fn region(start: u64, len: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, len, kind }
    }

    #[test]
    fn from_regions_refuses_unbounded_region_list() {
        // A hostile/unsanitized map with thousands of regions
        // must not make span selection scan (orders x regions)
        // unboundedly: refuse honestly past the cap even though
        // a usable span exists in the list.
        let mut regions = std::vec::Vec::new();
        for i in 0..5000u64 {
            regions.push(region(
                0x10_0000 + i * 0x10_0000,
                0x10_0000,
                MemoryKind::Usable,
            ));
        }
        let mut buf = [0u64; 64];
        assert!(BuddyFrameAllocator::from_regions(
            &mut buf,
            &regions,
            MAX_ORDER,
            ReclaimPolicy::default()
        )
        .is_err());
    }

    #[test]
    fn reserve_whole_fragmented_span_zeroes_free_counts() {
        // SPLIT subtree collapsing to RESERVED must retire every
        // counted free block below it, not just its children:
        // stale counts would report free frames that allocate()
        // then cannot find (false-ready accounting).
        let base = 0x40_0000u64;
        let mut buf = [0u64; 16];
        let mut a = BuddyFrameAllocator::new(&mut buf, base, 6).unwrap();
        let x = a.allocate(0).unwrap();
        let y = a.allocate(2).unwrap();
        a.reserve_range(base + 32 * PAGE_SIZE, PAGE_SIZE).unwrap();
        a.free(x, 0).unwrap();
        a.free(y, 2).unwrap();
        assert!(a.free_frames() > 0 && a.free_frames() < 64);
        a.reserve_range(base, 64 * PAGE_SIZE).unwrap();
        assert_eq!(a.free_frames(), 0);
        assert_eq!(a.reserved_frames(), 64);
        assert_eq!(a.allocated_frames(), 0);
        assert_eq!(a.largest_free_order(), None);
        assert_eq!(a.allocate(0), None);
    }

    #[test]
    fn seeded_alloc_free_reserve_model() {
        // Bitmap model over an order-6 span (64 frames): random
        // alloc/free/reserve must never hand out a frame twice,
        // never hand out a reserved frame, and accounting must
        // always sum to the span.
        let mut state = 0x77AA_3311_CCDD_5522u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let base = 0x40_0000u64;
        let mut buf = [0u64; 16];
        let mut a = BuddyFrameAllocator::new(&mut buf, base, 6).unwrap();
        // frame -> 0 free, 1 allocated, 2 reserved
        let mut model = [0u8; 64];
        let mut live: std::vec::Vec<(u64, u32)> = std::vec::Vec::new();
        for _ in 0..6000 {
            match next() % 4 {
                0 => {
                    let order = (next() % 8) as u32; // sometimes > span order
                                                     // Brute-force first-fit expectation from
                                                     // the model before allocating: the lowest
                                                     // aligned all-free block of this order.
                    let want = if order <= 6 {
                        let n = 1usize << order;
                        (0..64)
                            .step_by(n)
                            .find(|&f| model[f..f + n].iter().all(|&s| s == 0))
                            .map(|f| base + f as u64 * PAGE_SIZE)
                    } else {
                        None
                    };
                    let got = a.allocate(order);
                    assert_eq!(got, want, "first-fit order {order}");
                    assert!(a.alloc_visits <= 4 * (MAX_ORDER as usize + 1));
                    if let Some(addr) = got {
                        assert!(order <= 6);
                        assert_eq!(addr % (PAGE_SIZE << order), 0);
                        let first = ((addr - base) / PAGE_SIZE) as usize;
                        for f in first..first + (1usize << order) {
                            assert_eq!(model[f], 0, "frame {f} handed out twice/reserved");
                            model[f] = 1;
                        }
                        live.push((addr, order));
                    }
                }
                1 => {
                    if !live.is_empty() {
                        let idx = (next() as usize) % live.len();
                        let (addr, order) = live.swap_remove(idx);
                        a.free(addr, order).unwrap();
                        let first = ((addr - base) / PAGE_SIZE) as usize;
                        for f in first..first + (1usize << order) {
                            assert_eq!(model[f], 1);
                            model[f] = 0;
                        }
                    }
                }
                2 => {
                    // Reserve a random frame range (unaligned
                    // start/len included); it may legitimately
                    // fail over a live allocation, changing nothing.
                    let start = base + (next() % 70) * PAGE_SIZE + (next() % PAGE_SIZE);
                    let len = (next() % 8) * PAGE_SIZE + (next() % PAGE_SIZE);
                    let before = model;
                    match a.reserve_range(start, len) {
                        Ok(()) => {
                            let lo = start.max(base);
                            let hi = start.saturating_add(len).min(base + 64 * PAGE_SIZE);
                            if lo < hi && len > 0 {
                                let first = ((lo - base) / PAGE_SIZE) as usize;
                                let last = ((hi - base).div_ceil(PAGE_SIZE)) as usize;
                                for f in first..last {
                                    assert_ne!(model[f], 1, "reserved live frame {f}");
                                    model[f] = 2;
                                }
                            }
                        }
                        Err(_) => assert_eq!(model, before),
                    }
                }
                _ => {
                    // Hostile free of a random address/order: an
                    // error, or (rarely) a real block — in which
                    // case the model must agree it was allocated.
                    let addr = base + (next() % 80) * PAGE_SIZE;
                    let order = (next() % 8) as u32;
                    if a.free(addr, order).is_ok() {
                        let first = ((addr - base) / PAGE_SIZE) as usize;
                        assert!(first + (1usize << order) <= 64);
                        for f in first..first + (1usize << order) {
                            assert_eq!(model[f], 1);
                            model[f] = 0;
                        }
                        live.retain(|&(x, o)| !(x == addr && o == order));
                    }
                }
            }
            let free = model.iter().filter(|&&s| s == 0).count() as u64;
            let alloc = model.iter().filter(|&&s| s == 1).count() as u64;
            let reserved = model.iter().filter(|&&s| s == 2).count() as u64;
            assert_eq!(a.free_frames(), free);
            assert_eq!(a.allocated_frames(), alloc);
            assert_eq!(a.reserved_frames(), reserved);
            assert_eq!(free + alloc + reserved, 64);
            // largest_free_order from the maintained counts must
            // match a brute-force scan of the model: the largest
            // aligned all-free block.
            let mut want: Option<u32> = None;
            for order in (0..=6u32).rev() {
                let n = 1usize << order;
                if (0..64)
                    .step_by(n)
                    .any(|f| model[f..f + n].iter().all(|&s| s == 0))
                {
                    want = Some(order);
                    break;
                }
            }
            assert_eq!(a.largest_free_order(), want);
        }
    }

    #[test]
    fn allocate_first_fit_search_is_depth_bounded() {
        // Fragmented span where the only free block is the very
        // last frame: a left-first tree walk visits O(nodes)
        // before finding it. The search must be guided so the
        // visit count is O(MAX_ORDER), while still returning
        // the lowest-address (first-fit) block.
        let base = 0x100_0000u64;
        let order = 12u32;
        let mut buf = std::vec![0u64; storage_words(order)];
        let mut a = BuddyFrameAllocator::new(&mut buf, base, order).unwrap();
        let mut frames = std::vec::Vec::new();
        while let Some(addr) = a.allocate(0) {
            frames.push(addr);
        }
        assert_eq!(frames.len(), 1 << order);
        let last = *frames.last().unwrap();
        a.free(last, 0).unwrap();
        assert_eq!(a.allocate(0), Some(last));
        assert!(
            a.alloc_visits <= 4 * (MAX_ORDER as usize + 1),
            "allocate visited {} nodes on an order-{order} tree",
            a.alloc_visits
        );
        // First-fit preserved with several free blocks: lowest
        // address wins, and a larger request skips too-small
        // fragments without walking them all.
        a.free(frames[100], 0).unwrap();
        a.free(frames[50], 0).unwrap();
        assert_eq!(a.allocate(0), Some(frames[50]));
        assert!(a.alloc_visits <= 4 * (MAX_ORDER as usize + 1));
    }
}

#[cfg(test)]
mod proof30b_tests {
    use super::*;
    #[test]
    fn proof30b_span_below_low_reserve_refused() {
        let mut buf = [0u64; 4];
        assert!(
            BuddyFrameAllocator::new(&mut buf, 0, 0).is_err(),
            "null-page span accepted"
        );
        assert!(
            BuddyFrameAllocator::new(&mut buf, 0x8_0000, 0).is_err(),
            "span inside low-memory reserve accepted"
        );
        assert!(BuddyFrameAllocator::new(&mut buf, LOW_MEMORY_RESERVE_END, 0).is_ok());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_span_beyond_physical_limit_refused() {
        // Frames at/past 2^52 are not physical addresses the
        // paging code can encode (paging::ADDR_MASK).
        let mut storage = [0u64; 64];
        assert!(BuddyFrameAllocator::new(&mut storage, 1 << 52, 0).is_err());
        let mut storage = [0u64; 64];
        assert!(BuddyFrameAllocator::new(&mut storage, (1 << 52) - PAGE_SIZE, 1).is_err());
        let mut storage = [0u64; 64];
        assert!(BuddyFrameAllocator::new(&mut storage, (1 << 52) - PAGE_SIZE, 0).is_ok());
    }
    #[test]
    fn proof89_reserve_range_wrapping_refused() {
        // A wrapping reserve length must not silently reserve
        // the whole span (saturating end) or report success
        // for a range outside the span: the caller believes
        // specific frames are protected.
        let mut storage = [0u64; 64];
        let mut a = BuddyFrameAllocator::new(&mut storage, 0x10_0000, 2).unwrap();
        assert!(a.reserve_range(0x10_0000, u64::MAX).is_err());
        assert!(a.reserve_range(u64::MAX - 4095, 8192).is_err());
        // Nothing was reserved by the refused calls.
        assert_eq!(a.allocate(2), Some(0x10_0000));
    }
}
