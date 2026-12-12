// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::os::raw::c_void;

use crate::bindings::{CloseHandle, UnmapViewOfFile};
use crate::hypervisor::wrappers::HandleWrapper;

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::*;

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
