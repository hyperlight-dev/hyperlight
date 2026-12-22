// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use core::ffi::c_char;

/// Log a message from C guest code.
///
/// # Safety
/// `message` and `file` must point to live NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hl_log(
    level: log::Level,
    message: *const c_char,
    line: i32,
    file: *const c_char,
) {
    if log::log_enabled!(level) {
        // SAFETY: The caller supplies live NUL-terminated strings.
        let message = unsafe { core::ffi::CStr::from_ptr(message).to_string_lossy() };
        // SAFETY: The caller supplies live NUL-terminated strings.
        let file = unsafe { core::ffi::CStr::from_ptr(file).to_string_lossy() };

        log::logger().log(
            &log::RecordBuilder::new()
                .args(format_args!("{}: {}", level, message))
                .level(level)
                .line(Some(line as u32))
                .file(Some(&file))
                .build(),
        );
    }
}
