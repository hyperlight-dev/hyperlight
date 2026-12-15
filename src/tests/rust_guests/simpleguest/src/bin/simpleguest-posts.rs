// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

#![no_std]
#![no_main]

use hyperlight_guest_bin::host_comm::post_host;
use hyperlight_guest_bin::main;

/// Leave posts queued for the initialization halt.
#[main]
fn main() {
    for i in 0..3_i32 {
        post_host("HostRecord", i).expect("Failed to post HostRecord");
    }
}
