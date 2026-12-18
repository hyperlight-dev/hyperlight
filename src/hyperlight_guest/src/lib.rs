// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#![no_std]
#[cfg(all(feature = "trace_guest", not(target_arch = "x86_64")))]
compile_error!("trace_guest feature is only supported on x86_64 architecture");

extern crate alloc;

// Modules
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/mod.rs"]
mod arch;

pub mod error;
pub mod exit;
pub mod layout;
pub mod paging;
pub mod prim_alloc;
pub mod transport;
pub mod types;

#[cfg(feature = "streams")]
pub mod future;
#[cfg(feature = "streams")]
pub mod stream;
#[cfg_attr(
    not(any(feature = "streams", feature = "async-calls")),
    path = "task_noop.rs",
    doc(hidden)
)]
pub mod task;
