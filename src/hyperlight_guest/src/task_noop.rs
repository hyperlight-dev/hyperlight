// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use hyperlight_common::transport::StatusFlags;

/// Dispatch has no tasks to poll without streams or async calls.
#[inline]
pub fn run_ready() {}

/// No tasks contribute to guest activity.
pub(crate) fn status() -> StatusFlags {
    StatusFlags::empty()
}
