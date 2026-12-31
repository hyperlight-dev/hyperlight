// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::os::raw::c_void;

use hyperlight_common::vmem::PAGE_SIZE;
use windows_core::s;

use super::{HypervisorError, MapMemoryError};
use crate::bindings::{
    CloseHandle, GetModuleHandleA, GetProcAddress, UnmapViewOfFile,
    WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS, WHV_MEMORY_ACCESS_TYPE, WHV_PARTITION_HANDLE,
    WHvMemoryAccessWrite,
};
use crate::hypervisor::wrappers::HandleWrapper;

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::*;

// SDK layouts: https://learn.microsoft.com/virtualization/api/hypervisor-platform/funcs/whvadvisegparange
#[repr(C)]
struct GpaRange {
    guest_address: u64,
    size_in_bytes: u64,
}

impl GpaRange {
    fn scratch_prefix(guest_address: u64, scratch_size: usize, budget: usize) -> Option<Self> {
        let size = budget.min(scratch_size) / PAGE_SIZE * PAGE_SIZE;
        (size != 0).then_some(Self {
            guest_address,
            size_in_bytes: size as u64,
        })
    }
}

#[repr(C)]
struct PopulateAdvice {
    flags: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS,
    access_type: WHV_MEMORY_ACCESS_TYPE,
}

type AdviseGpaRange = unsafe extern "system" fn(
    WHV_PARTITION_HANDLE,
    *const GpaRange,
    u32,
    i32,
    *const PopulateAdvice,
    u32,
) -> windows_core::HRESULT;

pub(crate) fn prefault_scratch(
    partition: WHV_PARTITION_HANDLE,
    guest_address: u64,
    scratch_size: usize,
    budget: usize,
) -> Result<(), MapMemoryError> {
    let Some(range) = GpaRange::scratch_prefix(guest_address, scratch_size, budget) else {
        return Ok(());
    };
    let load_error = || MapMemoryError::LoadApi {
        api_name: "WHvAdviseGpaRange",
        source: windows_result::Error::from_thread(),
    };
    // SAFETY: the name is terminated. Existing WHP imports keep the module loaded.
    let module = unsafe { GetModuleHandleA(s!("winhvplatform.dll")) };
    if module.is_null() {
        return Err(load_error());
    }
    // SAFETY: the module is loaded and the name is terminated.
    let address =
        unsafe { GetProcAddress(module, s!("WHvAdviseGpaRange")) }.ok_or_else(load_error)?;
    // SAFETY: this SDK function has the signature and C layouts declared above.
    let advise = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, AdviseGpaRange>(address)
    };
    let advice = PopulateAdvice {
        flags: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS { AsUINT32: 0 },
        access_type: WHvMemoryAccessWrite,
    };
    // SAFETY: the stopped VM owns this mapped, writable scratch prefix. Both
    // buffers have the SDK layouts and remain valid throughout the call.
    unsafe {
        advise(
            partition,
            &range,
            1,
            0, // WHvAdviseGpaRangeCodePopulate
            &advice,
            std::mem::size_of_val(&advice) as u32,
        )
        .ok()
        .map_err(|error| MapMemoryError::Hypervisor(HypervisorError::WindowsError(error)))
    }
}

fn release_file_mapping(view_base: *mut c_void, mapping_handle: HandleWrapper) {
    unsafe {
        if let Err(error) = UnmapViewOfFile(view_base).ok() {
            tracing::error!("Failed to unmap file view at {view_base:?}: {error:?}");
        }

        if let Err(error) = CloseHandle(mapping_handle.into()).ok() {
            tracing::error!("Failed to close file mapping handle: {error:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefault_prefix_stays_within_the_byte_budget_and_scratch() {
        let start = 0x10000;
        let scratch_size = 8 * PAGE_SIZE;
        for (budget, expected) in [
            (0, None),
            (PAGE_SIZE - 1, None),
            (PAGE_SIZE, Some(PAGE_SIZE)),
            (PAGE_SIZE + 1, Some(PAGE_SIZE)),
            (usize::MAX, Some(scratch_size)),
        ] {
            assert_eq!(
                GpaRange::scratch_prefix(start, scratch_size, budget)
                    .map(|range| (range.guest_address, range.size_in_bytes)),
                expected.map(|size| (start, size as u64)),
            );
        }
    }

    #[test]
    fn subpage_prefault_budget_does_not_call_whp() {
        for budget in [0, PAGE_SIZE - 1] {
            prefault_scratch(std::ptr::null_mut(), 0, PAGE_SIZE, budget).unwrap();
        }
    }
}
