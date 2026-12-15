// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#![no_std]
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

extern crate alloc;

// The guest entry points link a panic handler that conflicts with the host test harness.
#[cfg(not(test))]
pub mod dispatch;
#[cfg(not(test))]
pub mod error;
pub mod logging;
#[cfg(not(test))]
pub mod return_value;
pub mod types;
