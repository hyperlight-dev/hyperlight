// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Fixed-slot pool with optional lower and required upper tiers.
//!
//! [`SlotPool`] manages one or two non-overlapping [`SlotLayout`]s. Each tier
//! contains independent, equal-sized slots tracked by a free list and an
//! allocation bitmap. Eligible requests try the lower tier first and fall back
//! to the upper tier only when the lower tier has no free slot.
//!
//! [`SlotPool::add_slots`] grows the upper tier with slots outside the layout.
//! Requests take them once the layout's upper slots are allocated.
//!
//! Each allocation occupies one slot. [`SlotPool::live_addrs`] reports ownership
//! in deterministic index order.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use fixedbitset::FixedBitSet;
use smallvec::SmallVec;

use super::{AllocError, Allocation};

/// Validated memory layout for one [`SlotPool`] tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotLayout {
    /// Start of the first slot.
    base_addr: u64,
    /// Capacity of each slot. Must fit in [`Allocation::len`].
    slot_size: u32,
    /// Number of slots.
    slot_count: usize,
}

impl SlotLayout {
    /// Validate exact fixed-slot placement.
    ///
    /// Rejects empty layouts, slots larger than [`u32::MAX`], and unrepresentable
    /// backing or free-list byte ranges.
    pub fn new(base_addr: u64, slot_size: usize, slot_count: usize) -> Result<Self, AllocError> {
        let slot_size = u32::try_from(slot_size).map_err(|_| AllocError::InvalidArg)?;

        if slot_size == 0 {
            return Err(AllocError::InvalidArg);
        }

        if slot_count == 0 {
            return Err(AllocError::EmptyRegion);
        }

        let byte_len = (slot_size as usize)
            .checked_mul(slot_count)
            .ok_or(AllocError::Overflow)?;

        base_addr
            .checked_add(u64::try_from(byte_len).map_err(|_| AllocError::Overflow)?)
            .ok_or(AllocError::Overflow)?;

        core::alloc::Layout::array::<u64>(slot_count).map_err(|_| AllocError::Overflow)?;

        Ok(Self {
            base_addr,
            slot_size,
            slot_count,
        })
    }

    /// Address of slot `index`, or `None` outside the layout.
    pub const fn slot_addr(self, index: usize) -> Option<u64> {
        if index >= self.slot_count {
            return None;
        }

        Some(self.base_addr + (index * self.slot_size()) as u64)
    }

    /// Start address of the first slot.
    pub const fn base_addr(self) -> u64 {
        self.base_addr
    }

    /// Capacity of each slot in bytes.
    pub const fn slot_size(self) -> usize {
        self.slot_size as usize
    }

    /// Number of equal-sized slots.
    pub const fn slot_count(self) -> usize {
        self.slot_count
    }

    /// Total bytes occupied by the slots.
    pub const fn byte_len(self) -> usize {
        self.slot_size as usize * self.slot_count
    }

    /// Exclusive end address.
    pub const fn end_addr(self) -> u64 {
        self.base_addr + self.byte_len() as u64
    }
}

/// Validated pool geometry independent of live allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLayout {
    lower: Option<SlotLayout>,
    upper: SlotLayout,
}

impl PoolLayout {
    /// Describe a pool with one slot size.
    pub const fn single(layout: SlotLayout) -> Self {
        Self {
            lower: None,
            upper: layout,
        }
    }

    /// Validate ordered, non-overlapping tiers with nondecreasing slot sizes.
    ///
    /// Equal-sized tiers must be adjacent and are combined into one tier.
    pub fn tiered(lower: SlotLayout, upper: SlotLayout) -> Result<Self, AllocError> {
        if lower.slot_size > upper.slot_size || lower.end_addr() > upper.base_addr {
            return Err(AllocError::InvalidArg);
        }

        if lower.slot_size == upper.slot_size {
            if lower.end_addr() != upper.base_addr {
                return Err(AllocError::InvalidArg);
            }

            let count = lower
                .slot_count
                .checked_add(upper.slot_count)
                .ok_or(AllocError::Overflow)?;

            let layout = SlotLayout::new(lower.base_addr, lower.slot_size(), count)?;
            return Ok(Self::single(layout));
        }

        Ok(Self {
            lower: Some(lower),
            upper,
        })
    }

    /// Pool tiers in lower-to-upper order.
    pub fn tiers(self) -> impl Iterator<Item = SlotLayout> {
        self.lower.into_iter().chain(core::iter::once(self.upper))
    }

    /// Total number of slots across all tiers.
    pub fn slot_count(self) -> usize {
        self.tiers().map(SlotLayout::slot_count).sum()
    }
}

/// Single-tier fixed-slot free list.
///
/// Tracks a fixed set of equal-sized buffer slots. Allocation pops a free slot
/// and deallocation returns it, both O(1). A [`FixedBitSet`] records which slots
/// are currently allocated, so double frees and frees of unknown addresses are
/// rejected without scanning the free list.
struct Tier {
    /// Start of this tier's backing memory.
    base_addr: u64,
    /// Capacity of this slot.
    slot_size: u32,
    /// Number of slots in this tier.
    count: usize,
    /// Free slot addresses, popped/pushed LIFO.
    free: SmallVec<[u64; 16]>,
    /// One bit per slot index; set means the slot is currently handed out.
    allocated: FixedBitSet,
}

impl Tier {
    fn from_layout(layout: SlotLayout) -> Result<Self, AllocError> {
        let mut free = SmallVec::new();
        free.try_reserve_exact(layout.slot_count)
            .map_err(|_| AllocError::Bookkeeping)?;

        Ok(Self {
            base_addr: layout.base_addr,
            slot_size: layout.slot_size,
            count: layout.slot_count,
            free,
            allocated: FixedBitSet::with_capacity(layout.slot_count),
        })
    }

    fn end(&self) -> u64 {
        self.base_addr + self.count as u64 * u64::from(self.slot_size)
    }

    fn contains(&self, addr: u64) -> bool {
        (self.base_addr..self.end()).contains(&addr)
    }

    /// Validate that `addr` names a slot start within the region.
    fn slot_of(&self, addr: u64) -> Result<usize, AllocError> {
        if !self.contains(addr) {
            return Err(AllocError::InvalidFree(addr, 0));
        }

        let off = addr - self.base_addr;
        if !off.is_multiple_of(u64::from(self.slot_size)) {
            return Err(AllocError::InvalidFree(addr, 0));
        }

        Ok((off / u64::from(self.slot_size)) as usize)
    }

    /// Validate that `addr` is a live (currently allocated) slot start.
    fn live_slot_of(&self, addr: u64) -> Result<usize, AllocError> {
        let slot = self.slot_of(addr)?;
        if !self.allocated.contains(slot) {
            return Err(AllocError::InvalidFree(addr, 0));
        }
        Ok(slot)
    }

    fn alloc(&mut self, len: usize) -> Result<Allocation, AllocError> {
        if len == 0 {
            return Err(AllocError::InvalidArg);
        }
        if len > self.slot_size as usize {
            return Err(AllocError::OutOfMemory);
        }

        let addr = self.free.pop().ok_or(AllocError::NoSpace)?;
        // Safety of the index: `addr` came from `free`, which only ever holds
        // valid slot starts.
        self.allocated
            .insert(((addr - self.base_addr) / u64::from(self.slot_size)) as usize);

        Ok(Allocation {
            addr,
            len: self.slot_size,
        })
    }

    fn dealloc_addr(&mut self, addr: u64) -> Result<(), AllocError> {
        let slot = self.live_slot_of(addr)?;
        self.allocated.set(slot, false);
        self.free.push(addr);
        Ok(())
    }

    /// Populate the free list from the allocation bitmap.
    fn rebuild_free(&mut self) {
        self.free.clear();

        for slot in self.allocated.zeroes() {
            self.free
                .push(self.base_addr + slot as u64 * u64::from(self.slot_size));
        }
    }

    fn allocation_len(&self, addr: u64) -> Result<usize, AllocError> {
        self.live_slot_of(addr)?;
        Ok(self.slot_size as usize)
    }

    fn slot_addr(&self, index: usize) -> Option<u64> {
        self.layout().slot_addr(index)
    }

    fn num_free(&self) -> usize {
        self.free.len()
    }

    fn append_live_addrs(&self, addrs: &mut Vec<u64>) {
        addrs.extend(
            self.allocated
                .ones()
                .map(|slot| self.base_addr + (slot * self.slot_size as usize) as u64),
        );
    }

    fn layout(&self) -> SlotLayout {
        SlotLayout {
            base_addr: self.base_addr,
            slot_size: self.slot_size,
            slot_count: self.count,
        }
    }
}

/// Upper-size slots outside the pool's layout.
///
/// Slots stay sorted by address, so binary search finds them and rejects double
/// frees and unknown addresses.
#[derive(Default)]
struct ExtraSlots {
    /// Slot start addresses in ascending order, each with whether it is allocated.
    slots: Vec<(u64, bool)>,
    /// Free slot addresses, popped/pushed LIFO.
    free: Vec<u64>,
}

impl ExtraSlots {
    /// Whether an extra slot of `slot_size` bytes overlaps `start..end`.
    fn overlaps(&self, start: u64, end: u64, slot_size: u64) -> bool {
        // Extra slots are disjoint and equal-sized, so only the last one that
        // starts before `end` can reach into the range.
        let before_end = self.slots.partition_point(|&(addr, _)| addr < end);

        self.slots[..before_end]
            .last()
            .is_some_and(|&(addr, _)| addr + slot_size > start)
    }

    /// Add the free slots of `layout`, which overlaps no existing slot.
    ///
    /// Both lists reserve room first, so an error leaves them unchanged. The free
    /// list keeps room for every slot, so frees never reallocate.
    fn add(&mut self, layout: SlotLayout) -> Result<(), AllocError> {
        let count = layout.slot_count();

        self.slots
            .try_reserve(count)
            .map_err(|_| AllocError::Bookkeeping)?;

        // The reservation succeeded, so this sum cannot overflow.
        let total = self.slots.len() + count;

        self.free
            .try_reserve(total - self.free.len())
            .map_err(|_| AllocError::Bookkeeping)?;

        // Scratch grows upward, so new slots usually follow every existing one.
        let sorted = self
            .slots
            .last()
            .is_none_or(|&(addr, _)| addr < layout.base_addr());

        for addr in (0..count).filter_map(|index| layout.slot_addr(index)) {
            self.slots.push((addr, false));
            self.free.push(addr);
        }

        if !sorted {
            self.slots.sort_unstable_by_key(|&(addr, _)| addr);
        }

        Ok(())
    }

    /// Index of the extra slot starting at `addr`.
    fn find(&self, addr: u64) -> Option<usize> {
        self.slots
            .binary_search_by_key(&addr, |&(slot, _)| slot)
            .ok()
    }

    fn alloc(&mut self, slot_size: u32) -> Result<Allocation, AllocError> {
        let addr = self.free.pop().ok_or(AllocError::NoSpace)?;

        // Free addresses always name extra slots, so this marks one allocated.
        if let Some(index) = self.find(addr) {
            self.slots[index].1 = true;
        }

        Ok(Allocation {
            addr,
            len: slot_size,
        })
    }

    fn dealloc_addr(&mut self, addr: u64) -> Result<(), AllocError> {
        let index = self
            .find(addr)
            .filter(|&index| self.slots[index].1)
            .ok_or(AllocError::InvalidFree(addr, 0))?;

        self.slots[index].1 = false;
        self.free.push(addr);
        Ok(())
    }

    fn is_live(&self, addr: u64) -> bool {
        self.find(addr).is_some_and(|index| self.slots[index].1)
    }

    fn append_live_addrs(&self, addrs: &mut Vec<u64>) {
        addrs.extend(
            self.slots
                .iter()
                .filter_map(|&(addr, live)| live.then_some(addr)),
        );
    }
}

struct Inner {
    lower: Option<Tier>,
    upper: Tier,
    extra: ExtraSlots,
}

impl Inner {
    fn new(layout: PoolLayout) -> Result<Self, AllocError> {
        Ok(Self {
            lower: layout.lower.map(Tier::from_layout).transpose()?,
            upper: Tier::from_layout(layout.upper)?,
            extra: ExtraSlots::default(),
        })
    }

    fn max_alloc_len(&self) -> usize {
        self.upper.slot_size as usize
    }

    fn alloc(&mut self, len: usize) -> Result<Allocation, AllocError> {
        if let Some(lower) = &mut self.lower
            && len <= lower.slot_size as usize
        {
            match lower.alloc(len) {
                Ok(alloc) => return Ok(alloc),
                Err(AllocError::NoSpace) => {}
                Err(err) => return Err(err),
            }
        }

        match self.upper.alloc(len) {
            Err(AllocError::NoSpace) => self.extra.alloc(self.upper.slot_size),
            res => res,
        }
    }

    /// Grow the upper tier by `count` slots at `base_addr`, outside every slot.
    fn add_slots(&mut self, base_addr: u64, count: usize) -> Result<(), AllocError> {
        let slot_size = self.upper.slot_size;
        let layout = SlotLayout::new(base_addr, slot_size as usize, count)?;
        let (start, end) = (layout.base_addr(), layout.end_addr());

        let in_tier = self
            .lower
            .iter()
            .chain(core::iter::once(&self.upper))
            .any(|tier| start < tier.end() && tier.base_addr < end);

        if in_tier || self.extra.overlaps(start, end, u64::from(slot_size)) {
            return Err(AllocError::InvalidArg);
        }

        self.extra.add(layout)
    }

    fn dealloc_addr(&mut self, addr: u64) -> Result<(), AllocError> {
        if let Some(lower) = &mut self.lower
            && lower.contains(addr)
        {
            return lower.dealloc_addr(addr);
        }

        if self.upper.contains(addr) {
            return self.upper.dealloc_addr(addr);
        }

        self.extra.dealloc_addr(addr)
    }

    fn allocation_len(&self, addr: u64) -> Result<usize, AllocError> {
        if let Some(lower) = &self.lower
            && lower.contains(addr)
        {
            return lower.allocation_len(addr);
        }

        if self.upper.contains(addr) {
            return self.upper.allocation_len(addr);
        }

        if !self.extra.is_live(addr) {
            return Err(AllocError::InvalidFree(addr, 0));
        }

        Ok(self.upper.slot_size as usize)
    }

    fn slot_addr(&self, mut index: usize) -> Option<u64> {
        if let Some(lower) = &self.lower {
            if index < lower.count {
                return lower.slot_addr(index);
            }

            index -= lower.count;
        }

        if index < self.upper.count {
            return self.upper.slot_addr(index);
        }

        let extra = index - self.upper.count;
        self.extra.slots.get(extra).map(|&(addr, _)| addr)
    }

    fn live_addrs(&self) -> Vec<u64> {
        let mut addrs = Vec::with_capacity(self.num_live());
        if let Some(lower) = &self.lower {
            lower.append_live_addrs(&mut addrs);
        }
        self.upper.append_live_addrs(&mut addrs);
        self.extra.append_live_addrs(&mut addrs);
        addrs
    }

    fn base_addr(&self) -> u64 {
        self.lower
            .as_ref()
            .map_or(self.upper.base_addr, |lower| lower.base_addr)
    }

    fn count(&self) -> usize {
        let lower = self.lower.as_ref().map_or(0, |lower| lower.count);
        lower + self.upper.count + self.extra.slots.len()
    }

    fn num_free(&self) -> usize {
        self.lower.as_ref().map_or(0, Tier::num_free) + self.num_free_upper()
    }

    fn num_free_upper(&self) -> usize {
        self.upper.num_free() + self.extra.free.len()
    }

    fn num_live(&self) -> usize {
        self.count() - self.num_free()
    }

    fn layout(&self) -> PoolLayout {
        PoolLayout {
            lower: self.lower.as_ref().map(Tier::layout),
            upper: self.upper.layout(),
        }
    }

    /// Byte span of the layout's tiers, including any gap.
    fn byte_len(&self) -> usize {
        (self.upper.layout().end_addr() - self.base_addr()) as usize
    }
}

/// A buffer pool with one or two fixed-slot tiers.
///
/// Allocation and deallocation are O(1) per layout slot and O(log n) per extra
/// slot. Eligible allocations first try the optional lower tier and fall back to
/// the required upper tier when the lower tier is full.
#[derive(Clone)]
pub struct SlotPool {
    inner: Rc<RefCell<Inner>>,
}

impl SlotPool {
    /// Create a single-tier recycling pool from exact slot placement.
    pub fn new(layout: SlotLayout) -> Result<Self, AllocError> {
        Self::from_layout(PoolLayout::single(layout))
    }

    /// Read-only allocation lookup, lower tier first and descending within each tier.
    ///
    /// Allocating each slot at its returned capacity reproduces this order in a fresh pool.
    pub(crate) fn alloc_for(layout: PoolLayout, mut index: usize) -> Option<Allocation> {
        for tier in layout.tiers() {
            if index < tier.slot_count() {
                let slot = tier.slot_count() - index - 1;

                return Some(Allocation {
                    addr: tier.slot_addr(slot)?,
                    len: tier.slot_size,
                });
            }

            index -= tier.slot_count();
        }

        None
    }

    /// Create a two-tier recycling pool from exact lower and upper layouts.
    ///
    /// The lower layout must precede the upper layout without overlap, and its
    /// slot size must not exceed the upper slot size. Adjacent equal-sized
    /// layouts form one tier.
    pub fn new_tiered(lower: SlotLayout, upper: SlotLayout) -> Result<Self, AllocError> {
        Self::from_layout(PoolLayout::tiered(lower, upper)?)
    }

    /// Create fresh allocation state for a validated pool layout.
    pub fn from_layout(layout: PoolLayout) -> Result<Self, AllocError> {
        Ok(Self::from_inner(Inner::new(layout)?))
    }

    fn from_inner(mut inner: Inner) -> Self {
        inner.upper.rebuild_free();
        if let Some(lower) = &mut inner.lower {
            lower.rebuild_free();
        }

        Self {
            inner: Rc::new(RefCell::new(inner)),
        }
    }

    /// Return every live slot address in deterministic tier and index order.
    pub fn live_addrs(&self) -> Vec<u64> {
        self.inner.borrow().live_addrs()
    }

    /// Pool geometry independent of current allocations and extra slots.
    pub fn layout(&self) -> PoolLayout {
        self.inner.borrow().layout()
    }

    /// Return the lower and upper tier layouts.
    pub fn layouts(&self) -> (Option<SlotLayout>, SlotLayout) {
        let layout = self.layout();
        (layout.lower, layout.upper)
    }

    /// Compute the address of slot `index`.
    ///
    /// Lower-tier slots come first, then upper-tier slots, then extra slots in
    /// address order. Returns `None` if `index >= count`.
    pub fn slot_addr(&self, index: usize) -> Option<u64> {
        self.inner.borrow().slot_addr(index)
    }

    /// Total number of free slots across all tiers.
    pub fn num_free(&self) -> usize {
        self.inner.borrow().num_free()
    }

    /// Total number of currently allocated slots across all tiers.
    pub fn num_live(&self) -> usize {
        self.inner.borrow().num_live()
    }

    /// Total number of free slots in the lower tier.
    pub fn num_free_lower(&self) -> usize {
        self.inner.borrow().lower.as_ref().map_or(0, Tier::num_free)
    }

    /// Total number of free slots in the upper tier, including extra slots.
    pub fn num_free_upper(&self) -> usize {
        self.inner.borrow().num_free_upper()
    }

    /// Grow the upper tier with `count` slots of the upper slot size at `base_addr`.
    ///
    /// The slots must not overlap the layout or existing extra slots. Requests take
    /// them once the layout's upper slots are allocated, and they stay until the
    /// pool drops. Returns [`AllocError::InvalidArg`] for an overlap,
    /// [`AllocError::Bookkeeping`] when the slot lists cannot grow, and the errors
    /// of [`SlotLayout::new`] for an invalid range.
    ///
    /// # Safety
    ///
    /// The range must be valid memory for the pool's producer. Nothing else may use
    /// it while that producer allocates from the pool.
    pub unsafe fn add_slots(&self, base_addr: u64, count: usize) -> Result<(), AllocError> {
        self.inner.borrow_mut().add_slots(base_addr, count)
    }

    /// Free a previously allocated slot by address.
    pub fn dealloc(&self, addr: u64) -> Result<(), AllocError> {
        self.inner.borrow_mut().dealloc_addr(addr)
    }

    /// Capacity of a live allocation by its start address.
    pub fn allocation_len(&self, addr: u64) -> Result<usize, AllocError> {
        self.inner.borrow().allocation_len(addr)
    }

    /// Base address of the layout's first tier.
    pub fn base_addr(&self) -> u64 {
        self.inner.borrow().base_addr()
    }

    /// Maximum slot size in bytes.
    pub fn slot_size(&self) -> usize {
        self.inner.borrow().max_alloc_len()
    }

    /// Slot size in bytes for the lower tier, if present.
    pub fn lower_slot_size(&self) -> Option<usize> {
        self.inner
            .borrow()
            .lower
            .as_ref()
            .map(|lower| lower.slot_size as usize)
    }

    /// Maximum slot size in bytes for the upper tier.
    pub fn upper_slot_size(&self) -> usize {
        self.inner.borrow().upper.slot_size as usize
    }

    /// Size in bytes of the largest free slot, or `None` when every slot is allocated.
    pub fn max_free_slot_size(&self) -> Option<usize> {
        let inner = self.inner.borrow();

        if inner.num_free_upper() != 0 {
            return Some(inner.upper.slot_size as usize);
        }

        inner
            .lower
            .as_ref()
            .filter(|lower| lower.num_free() != 0)
            .map(|lower| lower.slot_size as usize)
    }

    /// Total number of slots across all tiers.
    pub fn count(&self) -> usize {
        self.inner.borrow().count()
    }

    /// Allocate one slot holding at least `len` bytes.
    pub fn alloc(&self, len: usize) -> Result<Allocation, AllocError> {
        self.inner.borrow_mut().alloc(len)
    }

    /// Byte span of the layout, including any gap between tiers.
    pub fn byte_len(&self) -> usize {
        self.inner.borrow().byte_len()
    }

    #[cfg(test)]
    pub(crate) fn strong_count(&self) -> usize {
        Rc::strong_count(&self.inner)
    }
}
