// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::host_comm::call_host;
use crate::libc::EIO;

static ARC4RANDOM_RESEED: AtomicBool = AtomicBool::new(false);

pub(crate) fn invalidate_arc4random() {
    ARC4RANDOM_RESEED.store(true, Ordering::Relaxed);
}

// Picolibc checks this hook before returning buffered random bytes.
#[unsafe(no_mangle)]
extern "C" fn arc4random_fork_detect() -> crate::libc::c_int {
    ARC4RANDOM_RESEED.swap(false, Ordering::Relaxed).into()
}

#[unsafe(no_mangle)]
extern "C" fn arc4random_abort() -> ! {
    // SAFETY: The message is a static, null-terminated string.
    unsafe {
        hyperlight_guest::exit::abort_with_code_and_message(
            &[EIO as u8],
            c"arc4random: getentropy failed".as_ptr(),
        )
    }
}

/// Fills a guest buffer through the host entropy function. Returns an errno value.
///
/// # Safety
/// For nonzero `len` up to 256, a non-null `buf` must be valid for exclusive
/// writes to `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn hyperlight_getentropy(buf: *mut u8, len: usize) -> u32 {
    if len > 256 {
        return EIO;
    }
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return crate::libc::EFAULT;
    }

    let bytes = match call_host::<alloc::vec::Vec<u8>>("HostGetEntropy", (len as i32,)) {
        Ok(bytes) => bytes,
        Err(_) => return EIO,
    };
    if bytes.len() != len {
        return EIO;
    }

    // SAFETY: The caller provides writable storage for len bytes. The response
    // has exactly that length and occupies a separate guest allocation.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, len) };
    0
}
