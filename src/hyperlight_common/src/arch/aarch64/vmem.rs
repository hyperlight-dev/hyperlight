// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::vmem::sealed::TableMovabilityBase;
use crate::vmem::{
    BasicMapping, CowMapping, MapRequest, MapResponse, Mapping, MappingKind, SpaceAwareMapping,
    SpaceId, SpaceReferenceMapping, TableOps, TableReadOps, UpdateParent, UpdateParentNone,
    UpdateParentTable, Void, bits, modify_ptes, write_entry_updating,
};

pub const PAGE_SIZE: usize = 4096;
pub const PAGE_TABLE_SIZE: usize = 4096;
pub const PAGE_PRESENT: u64 = 1; // AArch64: bit 0 is the "valid" bit
pub const PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000; // bits [47:12]
pub type PageTableEntry = u64;
pub type VirtAddr = u64;
pub type PhysAddr = u64;

const VA_BITS: usize = 48;
pub const ATTR_INDEX_NORMAL: u8 = 0;
const SOFTWARE_USE_COW: u8 = 0b1;

const INVALID_KIND_MIN_BIT: u8 = 2;
const INVALID_KIND_MAX_BIT: u8 = 2;
const INVALID_KIND_ZERO_INIT: u8 = 0b1;
const INVALID_KIND_ZERO_INIT_PERM_READABLE_BIT: u8 = 8;
const INVALID_KIND_ZERO_INIT_PERM_WRITABLE_BIT: u8 = 9;
const INVALID_KIND_ZERO_INIT_PERM_EXECUTABLE_BIT: u8 = 10;

// Utility structures
impl<
    Op: TableOps<TableMovability = crate::vmem::MayMoveTable>,
    P: UpdateParent<Op, TableMoveInfo = Op::TableAddr>,
> UpdateParent<Op> for UpdateParentTable<Op, P>
{
    type TableMoveInfo = Op::TableAddr;
    type ChildType = UpdateParentTable<Op, Self>;
    fn update_parent(self, op: &Op, new_ptr: Op::TableAddr) {
        let pte = desc_for_table::<Op>(new_ptr);
        unsafe {
            write_entry_updating(op, self.parent, self.entry_ptr, pte);
        }
    }
    fn for_child_at_entry(self, entry_ptr: Op::TableAddr) -> Self::ChildType {
        Self::ChildType::new(self, entry_ptr)
    }
}
#[derive(Copy, Clone)]
pub(in crate::vmem) struct UpdateParentRoot {}
impl<Op: TableOps<TableMovability = crate::vmem::MayMoveTable>> UpdateParent<Op>
    for UpdateParentRoot
{
    type TableMoveInfo = Op::TableAddr;
    type ChildType = UpdateParentTable<Op, Self>;
    fn update_parent(self, op: &Op, new_ptr: Op::TableAddr) {
        unsafe {
            op.update_root(new_ptr);
        }
    }
    fn for_child_at_entry(self, entry_ptr: Op::TableAddr) -> Self::ChildType {
        Self::ChildType::new(self, entry_ptr)
    }
}
/// This trait is used to select appropriate implementations of
/// [`UpdateParent`] to be used, depending on whether a particular
/// implementation needs the ability to move tables.
pub(in crate::vmem) trait TableMovability<Op: TableReadOps + ?Sized, TableMoveInfo> {
    type RootUpdateParent: UpdateParent<Op, TableMoveInfo = TableMoveInfo>;
    fn root_update_parent() -> Self::RootUpdateParent;
}
impl<Op: TableOps<TableMovability = crate::vmem::MayMoveTable>> TableMovability<Op, Op::TableAddr>
    for crate::vmem::MayMoveTable
{
    type RootUpdateParent = UpdateParentRoot;
    fn root_update_parent() -> Self::RootUpdateParent {
        UpdateParentRoot {}
    }
}
impl<Op: TableReadOps> TableMovability<Op, Void> for crate::vmem::MayNotMoveTable {
    type RootUpdateParent = UpdateParentNone;
    fn root_update_parent() -> Self::RootUpdateParent {
        UpdateParentNone {}
    }
}

#[allow(clippy::identity_op)]
#[allow(clippy::precedence)]
fn desc_for_table<Op: TableOps>(table_addr: Op::TableAddr) -> u64 {
    Op::to_phys(table_addr) |
        // Don't set APTable[1:0] - we don't use hierarchical permissions
        // Don't set {U,P,}XNTable - we don't use hierarchical permissions
        // Don't set set Protected - we don't use FEAT_THE
        // We don't need to set AF on a table descriptor to avoid AF
        // faults. Since we don't enable FEAT_HAFT, there is no AF on
        // table descriptors, only on page descriptors.
        0b11 // table descriptor
}

// We do not currently use hugepage mappings in the guest, and so we
// do not need to worry about block descriptors at intermediate
// levels.

#[allow(clippy::identity_op)]
#[allow(clippy::precedence)]
fn desc_for_page(
    page_addr: u64,
    _readable: bool,
    writable: bool,
    executable: bool,
    software_use: u8,
    user_accessible: bool,
) -> u64 {
    // todo: make use of the Contiguous bit to reduce tlb pressure
    let xn = match (executable, user_accessible) {
        (true, true) => 0,
        (true, false) => 0b10,
        (false, _) => 0b11,
    };
    let ap = match (writable, user_accessible) {
        (true, true) => 0b01,
        (true, false) => 0b00,
        (false, true) => 0b11,
        (false, false) => 0b10,
    };
    page_addr |
        ((software_use as u64 & 0xf) << 55) |
        (xn << 53) |
        // we do not use hardware management of the dirty state
        // If we support hugepage block descriptors in the future, we
        // will need to support setting the nT bit here when the
        // hardware supports FEAT_BBM Level 1
        (0b1 << 11) | // always set nG for now, since multi-space
                      // support is not properly reflected in the
                      // mapping API.
        (0b1 << 10) | // we don't need AF tracking, so set it always
        (0b11 << 8) | // Inner Shareable
        (ap << 6) |
        ((ATTR_INDEX_NORMAL as u64) << 2) |
        0b11
}

#[allow(clippy::identity_op)]
#[allow(clippy::precedence)]
// Produces only page descriptors valid at Level 3; there is presently
// no support for block descriptors valid at earlier levels
unsafe fn map_page<
    Op: TableOps,
    P: UpdateParent<
            Op,
            TableMoveInfo = <Op::TableMovability as TableMovabilityBase<Op>>::TableMoveInfo,
        >,
>(
    op: &Op,
    mapping: &Mapping,
    r: MapResponse<Op, P>,
) {
    let presumed_base = mapping.phys_base + (r.vmin - mapping.virt_base);
    let desc = match &mapping.kind {
        MappingKind::Basic(bm) => desc_for_page(
            presumed_base,
            bm.readable,
            bm.writable,
            bm.executable,
            0,
            false,
        ),
        MappingKind::Cow(cm) => desc_for_page(
            presumed_base,
            cm.readable,
            false,
            cm.executable,
            SOFTWARE_USE_COW,
            false,
        ),
        MappingKind::Unmapped => 0,
        MappingKind::ZeroInit(bm) => {
            let mut desc = (INVALID_KIND_ZERO_INIT as u64) << INVALID_KIND_MIN_BIT;
            if bm.readable {
                desc |= 1 << INVALID_KIND_ZERO_INIT_PERM_READABLE_BIT
            }
            if bm.writable {
                desc |= 1 << INVALID_KIND_ZERO_INIT_PERM_WRITABLE_BIT
            }
            if bm.executable {
                desc |= 1 << INVALID_KIND_ZERO_INIT_PERM_EXECUTABLE_BIT
            }
            desc
        }
    };
    unsafe {
        write_entry_updating(op, r.update_parent, r.entry_ptr, desc);
    }
}

enum FinalLevelDescriptorKind {
    Page,
}
enum EarlyLevelDescriptorKind {
    Block,
    Table,
}
fn final_level_descriptor_kind(desc: u64) -> Option<FinalLevelDescriptorKind> {
    if desc & 3 == 3 {
        Some(FinalLevelDescriptorKind::Page)
    } else {
        None
    }
}
fn early_level_descriptor_kind(desc: u64) -> Option<EarlyLevelDescriptorKind> {
    match desc & 0b11 {
        0b01 => Some(EarlyLevelDescriptorKind::Block),
        0b11 => Some(EarlyLevelDescriptorKind::Table),
        _ => None,
    }
}

unsafe fn next_level_table_if_present<Op: TableReadOps>(
    op: &Op,
    addr: Op::TableAddr,
) -> Option<Op::TableAddr> {
    let desc: u64 = unsafe { op.read_entry(addr) };
    if let Some(EarlyLevelDescriptorKind::Table) = early_level_descriptor_kind(desc) {
        Some(Op::from_phys(bits::<47, 12>(desc) << 12))
    } else {
        None
    }
}

unsafe fn read_final_level_descriptor<Op: TableReadOps, P: UpdateParent<Op>>(
    op: &Op,
    rq: &MapResponse<Op, P>,
) -> Option<Mapping> {
    let desc = unsafe { op.read_entry(rq.entry_ptr) };
    if let Some(FinalLevelDescriptorKind::Page) = final_level_descriptor_kind(desc) {
        let phys_addr = bits::<47, 12>(desc) << 12;
        // Don't sign-extend to canonicalise, because we
        // only uses addresses in the lower half right
        // now---VA_BITS does not include the bit that
        // selects between the ttbr0 and ttbr1 spaces.
        let virt_addr = rq.vmin;
        // The division of flags in the mapping structure
        // does not perfectly capture the fact that
        // user-level data and instruction access
        // permissions can be different.  For now, we just
        // assume that the mapping should be marked as
        // executable if it was executable to the kernel
        // at all.
        let executable = bits::<53, 53>(desc) == 0;
        let _user_accessible = bits::<6, 6>(desc) != 0; // AP[1]
        let kind = if bits::<58, 55>(desc) == SOFTWARE_USE_COW as u64 {
            MappingKind::Cow(CowMapping {
                readable: true,
                executable,
            })
        } else {
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: bits::<7, 7>(desc) == 0, // AP[2]
                executable,
            })
        };
        Some(Mapping {
            phys_base: phys_addr,
            virt_base: virt_addr,
            len: PAGE_SIZE as u64,
            kind,
        })
    } else {
        let ik = bits::<INVALID_KIND_MAX_BIT, INVALID_KIND_MIN_BIT>(desc);
        match ik as u8 {
            INVALID_KIND_ZERO_INIT => Some(Mapping {
                phys_base: 0,
                virt_base: rq.vmin,
                len: PAGE_SIZE as u64,
                kind: MappingKind::ZeroInit(BasicMapping {
                    readable: desc & (1 << INVALID_KIND_ZERO_INIT_PERM_READABLE_BIT) != 0,
                    writable: desc & (1 << INVALID_KIND_ZERO_INIT_PERM_WRITABLE_BIT) != 0,
                    executable: desc & (1 << INVALID_KIND_ZERO_INIT_PERM_EXECUTABLE_BIT) != 0,
                }),
            }),
            _ => None, // do nothing - there is no mapping to record here
        }
    }
}

/// Page-mapping callback to allocate a next-level page table if necessary.
///
/// Should only be called on a [`MapResponse`] representing an entry
/// at level < 3, since it allocates a next-level table.
/// # Safety
/// This function modifies page table data structures, and should not be called concurrently
/// with any other operations that modify the page tables.
unsafe fn alloc_table_if_needed<
    Op: TableOps,
    P: UpdateParent<
            Op,
            TableMoveInfo = <Op::TableMovability as TableMovabilityBase<Op>>::TableMoveInfo,
        >,
>(
    op: &Op,
    x: MapResponse<Op, P>,
) -> MapRequest<Op, P::ChildType>
where
    P::ChildType: UpdateParent<Op>,
{
    let new_update_parent = x.update_parent.for_child_at_entry(x.entry_ptr);
    if let Some(table_base) = unsafe { next_level_table_if_present(op, x.entry_ptr) } {
        return MapRequest {
            table_base,
            vmin: x.vmin,
            len: x.len,
            update_parent: new_update_parent,
        };
    }
    // If we eventually support huge pages, we will need to check if
    // there was a Block descriptor here and follow the
    // break-before-make sequence.

    let page_addr = unsafe { op.alloc_table() };

    let pte = desc_for_table::<Op>(page_addr);
    unsafe {
        write_entry_updating(op, x.update_parent, x.entry_ptr, pte);
    };
    MapRequest {
        table_base: page_addr,
        vmin: x.vmin,
        len: x.len,
        update_parent: new_update_parent,
    }
}

unsafe fn require_table_exist<Op: TableReadOps, P: UpdateParent<Op>>(
    op: &Op,
    x: MapResponse<Op, P>,
) -> Option<MapRequest<Op, P::ChildType>>
where
    P::ChildType: UpdateParent<Op>,
{
    unsafe {
        next_level_table_if_present(op, x.entry_ptr).map(|table_base| MapRequest {
            table_base,
            vmin: x.vmin,
            len: x.len,
            update_parent: x.update_parent.for_child_at_entry(x.entry_ptr),
        })
    }
}

enum WalkNextLevelResponse<Op: TableReadOps, P: UpdateParent<Op>> {
    WalkNextLevel(MapResponse<Op, P>),
    AlreadySeen(SpaceReferenceMapping),
}

enum WalkNextLevelRequest<Op: TableReadOps, P: UpdateParent<Op>> {
    WalkNextLevel(MapRequest<Op, P>),
    AlreadySeen(SpaceReferenceMapping),
}
fn walk_check_request_seen<Op: TableReadOps, P: UpdateParent<Op>>(
    seen_pts: &RefCell<BTreeMap<u64, SpaceReferenceMapping>>,
    space: SpaceId,
    depth: usize,
    rq: MapRequest<Op, P>,
) -> WalkNextLevelRequest<Op, P> {
    match seen_pts.borrow_mut().entry(Op::to_phys(rq.table_base)) {
        Entry::Vacant(ve) => {
            ve.insert(SpaceReferenceMapping {
                depth,
                space,
                our_va: 0,
                their_va: rq.vmin,
            });
            WalkNextLevelRequest::WalkNextLevel(rq)
        }
        Entry::Occupied(oe) => {
            let mut sm = *oe.get();
            if sm.depth != depth {
                // Sharing a page table at different levels like this
                // is not supported in the Hyperlight memory
                // model. Ignore the "sharing".
                WalkNextLevelRequest::WalkNextLevel(rq)
            } else {
                sm.our_va = rq.vmin;
                WalkNextLevelRequest::AlreadySeen(sm)
            }
        }
    }
}
fn walk_next_level_table<Op: TableReadOps, P: UpdateParent<Op>>(
    op: &Op,
    x: WalkNextLevelResponse<Op, P>,
    next_depth: usize,
    space: SpaceId,
    seen_pts: &RefCell<BTreeMap<u64, SpaceReferenceMapping>>,
) -> Option<WalkNextLevelRequest<Op, P::ChildType>>
where
    P::ChildType: UpdateParent<Op>,
{
    let rq = match x {
        WalkNextLevelResponse::WalkNextLevel(rq) => rq,
        WalkNextLevelResponse::AlreadySeen(sm) => {
            return Some(WalkNextLevelRequest::AlreadySeen(sm));
        }
    };
    let next_base = unsafe { require_table_exist(op, rq)? };
    Some(walk_check_request_seen(
        seen_pts, space, next_depth, next_base,
    ))
}

fn do_walk_next_level<
    const HIGH_BIT: u8,
    const LOW_BIT: u8,
    Op: TableReadOps,
    P: UpdateParent<Op>,
>(
    x: WalkNextLevelRequest<Op, P>,
) -> impl Iterator<Item = WalkNextLevelResponse<Op, P>> {
    let (iter_a, iter_b) = match x {
        WalkNextLevelRequest::WalkNextLevel(rq) => (
            Some(
                modify_ptes::<HIGH_BIT, LOW_BIT, Op, P>(rq)
                    .map(|r| WalkNextLevelResponse::WalkNextLevel(r)),
            ),
            None,
        ),
        WalkNextLevelRequest::AlreadySeen(sm) => (
            None,
            Some(core::iter::once(WalkNextLevelResponse::AlreadySeen(sm))),
        ),
    };
    iter_a
        .into_iter()
        .flatten()
        .chain(iter_b.into_iter().flatten())
}

/// # Safety
/// See `TableOps` documentation.
#[allow(clippy::missing_safety_doc)]
pub unsafe fn map<Op: TableOps>(op: &Op, mapping: Mapping) {
    modify_ptes::<47, 39, Op, _>(MapRequest {
        table_base: op.root_table(),
        vmin: mapping.virt_base,
        len: mapping.len,
        update_parent: Op::TableMovability::root_update_parent(),
    })
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<38, 30, Op, _>)
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<29, 21, Op, _>)
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<20, 12, Op, _>)
    .map(|r| unsafe { map_page(op, &mapping, r) })
    .for_each(drop);
}

/// # Safety
/// See `TableOps` documentation.
#[allow(clippy::missing_safety_doc)]
pub unsafe fn modify_mapping<Op: TableOps>(
    op: &Op,
    vmin: VirtAddr,
    len: u64,
    mut f: impl FnMut(VirtAddr, Mapping) -> MappingKind,
) {
    modify_ptes::<47, 39, Op, _>(MapRequest {
        table_base: op.root_table(),
        vmin,
        len,
        update_parent: Op::TableMovability::root_update_parent(),
    })
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<38, 30, Op, _>)
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<29, 21, Op, _>)
    .map(|r| unsafe { alloc_table_if_needed(op, r) })
    .flat_map(modify_ptes::<20, 12, Op, _>)
    .map(|r| unsafe {
        let mut mapping = read_final_level_descriptor(op, &r).unwrap_or(Mapping {
            phys_base: 0,
            virt_base: r.vmin,
            len: PAGE_SIZE as u64,
            kind: MappingKind::Unmapped,
        });
        mapping.kind = f(r.vmin, mapping);
        map_page(op, &mapping, r);
    })
    .for_each(drop);
}

/// # Safety
/// See `TableReadOps` documentation.
#[allow(clippy::missing_safety_doc)]
pub unsafe fn virt_to_phys<'a, Op: TableReadOps + 'a>(
    op: impl core::convert::AsRef<Op> + Copy + 'a,
    address: u64,
    len: u64,
) -> impl Iterator<Item = Mapping> + 'a {
    // The guest fault handler runs this on a small stack. The multi-space walk
    // below needs much larger frames in debug builds.
    let addr = address & ((1u64 << VA_BITS) - 1);
    let vmin = addr & !((PAGE_SIZE as u64) - 1);
    let vmax = core::cmp::min(addr + len, 1u64 << VA_BITS);

    modify_ptes::<47, 39, Op, _>(MapRequest {
        table_base: op.as_ref().root_table(),
        vmin,
        len: vmax.saturating_sub(vmin),
        update_parent: UpdateParentNone {},
    })
    .filter_map(move |r| unsafe { require_table_exist(op.as_ref(), r) })
    .flat_map(modify_ptes::<38, 30, Op, _>)
    .filter_map(move |r| unsafe { require_table_exist(op.as_ref(), r) })
    .flat_map(modify_ptes::<29, 21, Op, _>)
    .filter_map(move |r| unsafe { require_table_exist(op.as_ref(), r) })
    .flat_map(modify_ptes::<20, 12, Op, _>)
    .filter_map(move |r| unsafe { read_final_level_descriptor(op.as_ref(), &r) })
}

#[allow(clippy::missing_safety_doc)]
unsafe fn internal_walk_va_spaces<'a, Op: TableReadOps + 'a>(
    op: impl core::convert::AsRef<Op> + Copy + 'a,
    roots: impl Iterator<Item = Op::TableAddr> + 'a,
    address: u64,
    len: u64,
) -> impl Iterator<
    Item = (
        SpaceId,
        impl Iterator<Item = crate::vmem::SpaceAwareMapping>,
    ),
> + 'a {
    let addr = address & ((1u64 << VA_BITS) - 1);
    let vmin = addr & !((PAGE_SIZE as u64) - 1);
    let vmax = core::cmp::min(addr + len, 1u64 << VA_BITS);
    let seen_pts = Rc::new(RefCell::new(BTreeMap::new()));
    roots.into_iter().map(move |root| {
        let root_id = Op::to_phys(root);
        let root_req = walk_check_request_seen(
            &seen_pts,
            root_id,
            0,
            MapRequest {
                table_base: root,
                vmin,
                len: vmax.saturating_sub(vmin),
                update_parent: UpdateParentNone {},
            },
        );
        let seen_pts_1 = seen_pts.clone();
        let seen_pts_2 = seen_pts.clone();
        let seen_pts_3 = seen_pts.clone();
        let iter = do_walk_next_level::<47, 39, Op, _>(root_req)
            .filter_map(move |r| walk_next_level_table(op.as_ref(), r, 1, root_id, &seen_pts_1))
            .flat_map(do_walk_next_level::<38, 30, Op, _>)
            .filter_map(move |r| walk_next_level_table(op.as_ref(), r, 2, root_id, &seen_pts_2))
            .flat_map(do_walk_next_level::<29, 21, Op, _>)
            .filter_map(move |r| walk_next_level_table(op.as_ref(), r, 3, root_id, &seen_pts_3))
            .flat_map(do_walk_next_level::<20, 12, Op, _>)
            .filter_map(move |r| {
                let rq = match r {
                    WalkNextLevelResponse::AlreadySeen(sm) => {
                        return Some(SpaceAwareMapping::AnotherSpace(sm));
                    }
                    WalkNextLevelResponse::WalkNextLevel(rq) => rq,
                };
                unsafe {
                    read_final_level_descriptor(op.as_ref(), &rq).map(SpaceAwareMapping::ThisSpace)
                }
            });
        (root_id, iter)
    })
}

#[allow(clippy::missing_safety_doc)]
pub unsafe fn walk_va_spaces<Op: TableReadOps>(
    op: impl core::convert::AsRef<Op> + Copy,
    roots: &[Op::TableAddr],
    address: u64,
    len: u64,
) -> Vec<(SpaceId, Vec<crate::vmem::SpaceAwareMapping>)> {
    unsafe {
        internal_walk_va_spaces(&op, roots.iter().cloned(), address, len)
            .map(|(id, mappings)| {
                let mut collected = Vec::new();
                for mapping in mappings {
                    crate::vmem::push_space_mapping(&mut collected, mapping);
                }
                (id, collected)
            })
            .collect::<Vec<_>>()
    }
}

/// Stub — see [`crate::vmem::space_aware_map`].
#[allow(clippy::missing_safety_doc)]
pub unsafe fn space_aware_map<Op: TableOps>(
    _op: &Op,
    _ref_map: crate::vmem::SpaceReferenceMapping,
    _built_roots: &::alloc::collections::BTreeMap<crate::vmem::SpaceId, Op::TableAddr>,
) {
    // in practice, we never construct page tables that would result
    // in reaching this right now. todo: implement this properly
    debug_assert!(false, "space_aware_map is not yet supported on aarch64");
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    use super::*;
    use crate::vmem::{
        BasicMapping, MapRequest, Mapping, MappingKind, MayNotMoveTable,
        PAGE_TABLE_ENTRIES_PER_TABLE, TableOps, TableReadOps, UpdateParentNone, Void, bits,
        modify_ptes,
    };

    const AP_READ_ONLY: u64 = 1 << 7;
    const XN_EL0_BIT: u64 = 1 << 53;

    /// A mock TableOps implementation that stores page tables in
    /// memory, so the mapping code can be tested without hardware
    /// page tables.
    struct MockTableOps {
        tables: RefCell<Vec<[u64; PAGE_TABLE_ENTRIES_PER_TABLE]>>,
    }

    impl core::convert::AsRef<MockTableOps> for MockTableOps {
        fn as_ref(&self) -> &Self {
            self
        }
    }

    impl MockTableOps {
        fn new() -> Self {
            Self {
                tables: RefCell::new(vec![[0u64; PAGE_TABLE_ENTRIES_PER_TABLE]]),
            }
        }

        fn table_count(&self) -> usize {
            self.tables.borrow().len()
        }

        fn get_entry(&self, table_idx: usize, entry_idx: usize) -> u64 {
            self.tables.borrow()[table_idx][entry_idx]
        }

        fn leaf_entry(&self, virt_base: u64) -> u64 {
            let l3_index = bits::<20, 12>(virt_base) as usize;
            self.get_entry(3, l3_index)
        }
    }

    impl TableReadOps for MockTableOps {
        type TableAddr = (usize, usize);

        fn entry_addr(addr: Self::TableAddr, entry_offset: u64) -> Self::TableAddr {
            let phys = Self::to_phys(addr) + entry_offset;
            Self::from_phys(phys)
        }

        unsafe fn read_entry(&self, addr: Self::TableAddr) -> u64 {
            self.tables.borrow()[addr.0][addr.1]
        }

        fn to_phys(addr: Self::TableAddr) -> PhysAddr {
            (addr.0 as u64 * PAGE_TABLE_SIZE as u64) + (addr.1 as u64 * 8)
        }

        fn from_phys(addr: PhysAddr) -> Self::TableAddr {
            let table_idx = (addr / PAGE_TABLE_SIZE as u64) as usize;
            let entry_idx = ((addr % PAGE_TABLE_SIZE as u64) / 8) as usize;
            (table_idx, entry_idx)
        }

        fn root_table(&self) -> Self::TableAddr {
            (0, 0)
        }
    }

    impl TableOps for MockTableOps {
        type TableMovability = MayNotMoveTable;

        unsafe fn alloc_table(&self) -> Self::TableAddr {
            let mut tables = self.tables.borrow_mut();
            let idx = tables.len();
            tables.push([0u64; PAGE_TABLE_ENTRIES_PER_TABLE]);
            (idx, 0)
        }

        unsafe fn write_entry(&self, addr: Self::TableAddr, entry: u64) -> Option<Void> {
            self.tables.borrow_mut()[addr.0][addr.1] = entry;
            None
        }

        unsafe fn update_root(&self, impossible: Void) {
            match impossible {}
        }
    }

    fn basic_mapping(phys_base: u64, virt_base: u64, len: u64) -> Mapping {
        Mapping {
            phys_base,
            virt_base,
            len,
            kind: MappingKind::Basic(BasicMapping {
                readable: true,
                writable: true,
                executable: false,
            }),
        }
    }

    #[test]
    fn test_map_single_page() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64)) };

        assert_eq!(ops.table_count(), 4);

        let root_entry = ops.get_entry(0, 0);
        assert_ne!(root_entry & PAGE_PRESENT, 0);
        assert_eq!(root_entry & 0b11, 0b11, "root entry must be a table");

        let pte = ops.leaf_entry(0x1000);
        assert_ne!(pte & PAGE_PRESENT, 0);
        assert_eq!(pte & PTE_ADDR_MASK, 0x8000);
        assert_eq!(pte & AP_READ_ONLY, 0, "page should be writable");
        assert_ne!(pte & XN_EL0_BIT, 0, "page should not be executable");
        assert_ne!(pte & (1 << 10), 0, "AF should be set");
    }

    #[test]
    fn test_map_executable_read_only_page() {
        let ops = MockTableOps::new();
        let mapping = Mapping {
            phys_base: 0x8000,
            virt_base: 0x2000,
            len: PAGE_SIZE as u64,
            kind: MappingKind::Basic(BasicMapping {
                readable: true,
                writable: false,
                executable: true,
            }),
        };
        unsafe { map(&ops, mapping) };

        let pte = ops.leaf_entry(0x2000);
        assert_eq!(pte & PTE_ADDR_MASK, 0x8000);
        assert_ne!(pte & AP_READ_ONLY, 0, "page should be read-only");
        assert_eq!(pte & XN_EL0_BIT, 0, "page should be executable");
    }

    #[test]
    fn test_map_multiple_pages() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x80000, 0x10000, 4 * PAGE_SIZE as u64)) };

        for i in 0..4 {
            let virt = 0x10000 + i * PAGE_SIZE as u64;
            let phys = 0x80000 + i * PAGE_SIZE as u64;
            let pte = ops.leaf_entry(virt);
            assert_ne!(pte & PAGE_PRESENT, 0, "page {i} should be present");
            assert_eq!(pte & PTE_ADDR_MASK, phys, "page {i} phys address");
        }
    }

    #[test]
    fn test_map_spans_multiple_page_tables() {
        let ops = MockTableOps::new();
        unsafe {
            map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64));
            map(&ops, basic_mapping(0x9000, 0x20_0000, PAGE_SIZE as u64));
        }

        assert_eq!(ops.table_count(), 5, "a second level-3 table is allocated");

        let first = unsafe { virt_to_phys(&ops, 0x1000, 1).next() }.unwrap();
        let second = unsafe { virt_to_phys(&ops, 0x20_0000, 1).next() }.unwrap();
        assert_eq!((first.virt_base, first.phys_base), (0x1000, 0x8000));
        assert_eq!((second.virt_base, second.phys_base), (0x20_0000, 0x9000));
    }

    #[test]
    fn test_map_reuses_existing_tables() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64)) };
        let tables_after_first = ops.table_count();

        unsafe { map(&ops, basic_mapping(0x9000, 0x5000, PAGE_SIZE as u64)) };

        assert_eq!(ops.table_count(), tables_after_first);
        assert_eq!(ops.leaf_entry(0x1000) & PTE_ADDR_MASK, 0x8000);
        assert_eq!(ops.leaf_entry(0x5000) & PTE_ADDR_MASK, 0x9000);
    }

    #[test]
    fn test_map_cow_page() {
        let ops = MockTableOps::new();
        let mapping = Mapping {
            phys_base: 0x8000,
            virt_base: 0x3000,
            len: PAGE_SIZE as u64,
            kind: MappingKind::Cow(CowMapping {
                readable: true,
                executable: false,
            }),
        };
        unsafe { map(&ops, mapping) };

        let pte = ops.leaf_entry(0x3000);
        assert_eq!(bits::<58, 55>(pte), SOFTWARE_USE_COW as u64);
        assert_ne!(pte & AP_READ_ONLY, 0, "COW pages are read-only");
    }

    #[test]
    fn test_map_zero_init_page() {
        let ops = MockTableOps::new();
        let kind = MappingKind::ZeroInit(BasicMapping {
            readable: true,
            writable: true,
            executable: true,
        });
        unsafe {
            map(
                &ops,
                Mapping {
                    phys_base: 0,
                    virt_base: 0x4000,
                    len: PAGE_SIZE as u64,
                    kind,
                },
            )
        };

        let pte = ops.leaf_entry(0x4000);
        assert_eq!(pte & PAGE_PRESENT, 0, "zero-init pages are not present");
        assert_eq!(
            bits::<INVALID_KIND_MAX_BIT, INVALID_KIND_MIN_BIT>(pte),
            INVALID_KIND_ZERO_INIT as u64
        );

        let mappings = unsafe { virt_to_phys(&ops, 0x4000, 1).collect::<Vec<_>>() };
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].kind, kind);
    }

    #[test]
    fn test_virt_to_phys_mapped_address() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64)) };

        let mapping = unsafe { virt_to_phys(&ops, 0x1000, 1).next() }.unwrap();
        assert_eq!(mapping.phys_base, 0x8000);
        assert_eq!(mapping.virt_base, 0x1000);
        assert_eq!(mapping.len, PAGE_SIZE as u64);
    }

    #[test]
    fn test_virt_to_phys_unaligned_address() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64)) };

        let mapping = unsafe { virt_to_phys(&ops, 0x1234, 1).next() }.unwrap();
        assert_eq!(mapping.phys_base, 0x8000);
    }

    #[test]
    fn test_virt_to_phys_spanning_pages() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x8000, 0x1000, 3 * PAGE_SIZE as u64)) };

        let mappings = unsafe { virt_to_phys(&ops, 0x1F00, 0x300).collect::<Vec<_>>() };
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].phys_base, 0x8000);
        assert_eq!(mappings[1].phys_base, 0x9000);

        let mappings =
            unsafe { virt_to_phys(&ops, 0x1234, 2 * PAGE_SIZE as u64 + 0x10).collect::<Vec<_>>() };
        assert_eq!(mappings.len(), 3);
        assert_eq!(mappings[2].phys_base, 0xA000);
    }

    #[test]
    fn test_virt_to_phys_perms() {
        for kind in [
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: false,
                executable: false,
            }),
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: false,
                executable: true,
            }),
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: true,
                executable: false,
            }),
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: true,
                executable: true,
            }),
            MappingKind::Cow(CowMapping {
                readable: true,
                executable: false,
            }),
            MappingKind::Cow(CowMapping {
                readable: true,
                executable: true,
            }),
        ] {
            let ops = MockTableOps::new();
            let mapping = Mapping {
                phys_base: 0x1000,
                virt_base: 0x1000,
                len: PAGE_SIZE as u64,
                kind,
            };
            unsafe { map(&ops, mapping) };
            let read_back = unsafe { virt_to_phys(&ops, 0x1000, 1).next() }.unwrap();
            assert_eq!(read_back.kind, kind);
        }
    }

    #[test]
    fn test_virt_to_phys_unmapped_address() {
        let ops = MockTableOps::new();
        assert!(unsafe { virt_to_phys(&ops, 0x1000, 1).next() }.is_none());
    }

    #[test]
    fn test_virt_to_phys_partially_mapped() {
        let ops = MockTableOps::new();
        unsafe {
            map(&ops, basic_mapping(0x8000, 0x1000, PAGE_SIZE as u64));
            map(&ops, basic_mapping(0xA000, 0x3000, PAGE_SIZE as u64));
        }

        let mappings =
            unsafe { virt_to_phys(&ops, 0x1000, 4 * PAGE_SIZE as u64).collect::<Vec<_>>() };
        assert_eq!(mappings.len(), 2);
        assert_eq!(
            (mappings[0].virt_base, mappings[0].phys_base),
            (0x1000, 0x8000)
        );
        assert_eq!(
            (mappings[1].virt_base, mappings[1].phys_base),
            (0x3000, 0xA000)
        );
    }

    #[test]
    fn test_modify_mapping_downgrades_page() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x1000, 0x1000, PAGE_SIZE as u64)) };
        assert_eq!(ops.leaf_entry(0x1000) & AP_READ_ONLY, 0);

        unsafe {
            modify_mapping(&ops, 0x1000, PAGE_SIZE as u64, |_, mapping| {
                match mapping.kind {
                    MappingKind::Basic(_) => MappingKind::Basic(BasicMapping {
                        readable: true,
                        writable: false,
                        executable: false,
                    }),
                    other => other,
                }
            })
        };

        let pte = ops.leaf_entry(0x1000);
        assert_ne!(pte & AP_READ_ONLY, 0, "page should now be read-only");
        assert_eq!(pte & PTE_ADDR_MASK, 0x1000, "phys address should be kept");
    }

    #[test]
    fn test_modify_mapping_unmaps_page() {
        let ops = MockTableOps::new();
        unsafe { map(&ops, basic_mapping(0x1000, 0x1000, PAGE_SIZE as u64)) };

        unsafe { modify_mapping(&ops, 0x1000, PAGE_SIZE as u64, |_, _| MappingKind::Unmapped) };

        assert_eq!(ops.leaf_entry(0x1000), 0);
        assert!(unsafe { virt_to_phys(&ops, 0x1000, 1).next() }.is_none());
    }

    #[test]
    fn test_modify_ptes_single_page() {
        let ops = MockTableOps::new();
        let request = MapRequest {
            table_base: ops.root_table(),
            vmin: 0x1000,
            len: PAGE_SIZE as u64,
            update_parent: UpdateParentNone {},
        };

        let responses: Vec<_> = modify_ptes::<20, 12, MockTableOps, _>(request).collect();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].vmin, 0x1000);
        assert_eq!(responses[0].len, PAGE_SIZE as u64);
    }

    #[test]
    fn test_modify_ptes_unaligned_start() {
        let ops = MockTableOps::new();
        let request = MapRequest {
            table_base: ops.root_table(),
            vmin: 0x1800,
            len: 0x1000,
            update_parent: UpdateParentNone {},
        };

        let responses: Vec<_> = modify_ptes::<20, 12, MockTableOps, _>(request).collect();
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].vmin, 0x1800);
        assert_eq!(responses[0].len, 0x800);
        assert_eq!(responses[1].vmin, 0x2000);
    }

    #[test]
    fn test_modify_ptes_zero_length() {
        let ops = MockTableOps::new();
        let request = MapRequest {
            table_base: ops.root_table(),
            vmin: 0x1000,
            len: 0,
            update_parent: UpdateParentNone {},
        };

        assert_eq!(modify_ptes::<20, 12, MockTableOps, _>(request).count(), 0);
    }

    #[test]
    fn test_entry_addr_from_table_base() {
        assert_eq!(MockTableOps::entry_addr((2, 0), 40), (2, 5));
    }

    #[test]
    fn test_to_phys_from_phys_roundtrip() {
        let addr = (3, 42);
        assert_eq!(MockTableOps::from_phys(MockTableOps::to_phys(addr)), addr);
    }
}
