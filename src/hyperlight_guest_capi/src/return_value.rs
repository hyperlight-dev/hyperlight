// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char};

use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;

use crate::dispatch::take_last_host_return;
use crate::types::{FfiByteChunks, FfiReturnValue, FfiVec, OwnedFfiByteChunks};

// The reason for the capitalized type in the function names below
// is to match the names of the variants in hl_ValueType,
// which is used in the C macros in macro.h

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Int(value: i32) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::int(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_UInt(value: u32) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::uint(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Long(value: i64) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::long(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_ULong(value: u64) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::ulong(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Float(value: f32) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::float(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Double(value: f64) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::double(value))
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Void() -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::void())
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `value` must point to a live NUL-terminated string.
pub unsafe extern "C" fn hl_result_from_String(value: *const c_char) -> Box<FfiReturnValue> {
    // SAFETY: callers provide a live NUL-terminated string.
    let value = unsafe { CStr::from_ptr(value) };
    Box::new(FfiReturnValue::string(value))
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `data` must reference `len` readable bytes when `len` is nonzero.
pub unsafe extern "C" fn hl_result_from_Bytes(data: *const u8, len: usize) -> Box<FfiReturnValue> {
    let value = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: callers provide `len` readable bytes.
        unsafe { core::slice::from_raw_parts(data, len) }.to_vec()
    };
    Box::new(FfiReturnValue::bytes(value))
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Every pointer in `value` must reference its declared number of bytes.
pub unsafe extern "C" fn hl_result_from_ByteChunks(value: FfiByteChunks) -> Box<FfiReturnValue> {
    // SAFETY: required by the caller.
    Box::new(unsafe { FfiReturnValue::byte_chunks(value) })
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_result_from_Bool(value: bool) -> Box<FfiReturnValue> {
    Box::new(FfiReturnValue::boolean(value))
}

//--- Functions for getting values returned by host functions calls

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_Int() -> i32 {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_UInt() -> u32 {
    take_last_host_return()
}

// the same for long, ulong
#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_Long() -> i64 {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_ULong() -> u64 {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_Bool() -> bool {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_Float() -> f32 {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_Double() -> f64 {
    take_last_host_return()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_String() -> *const c_char {
    let string_value: String = take_last_host_return();

    let c_string = CString::new(string_value).expect("Failed to create CString");
    c_string.into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_get_host_return_value_as_ByteChunks() -> *mut FfiByteChunks {
    let chunks: Vec<Bytes> = take_last_host_return();

    OwnedFfiByteChunks::into_raw(chunks)
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `value` must be null or a pointer returned by
/// [`hl_get_host_return_value_as_ByteChunks`] that has not already been freed.
pub unsafe extern "C" fn hl_free_byte_chunks(value: *mut FfiByteChunks) {
    // SAFETY: required by the caller.
    unsafe { OwnedFfiByteChunks::free(value) };
}

/// Join `value` into one owned buffer. This copies the bytes once.
///
/// # Safety
///
/// When `count` is nonzero, `chunks` must point to an aligned array of `count` initialized
/// descriptors. Each descriptor with a nonzero `len` must point to `len` readable bytes. A
/// zero `count` or `len` needs no valid pointer. The descriptor array and each span must lie
/// within one allocation of at most `isize::MAX` bytes. The descriptors and bytes must stay
/// readable and unchanged until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hl_byte_chunks_concat(value: FfiByteChunks) -> Box<FfiVec> {
    // SAFETY: required by the caller.
    let joined = unsafe { value.concat() };
    // SAFETY: `hl_free_vec` reclaims the allocation.
    Box::new(unsafe { FfiVec::from_vec(joined) })
}

/// # Safety
///
/// `value` must be null or a pointer returned by [`hl_byte_chunks_concat`]
/// that has not already been freed. Its `data` and `len` must be unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hl_free_vec(value: *mut FfiVec) {
    if !value.is_null() {
        // SAFETY: required by the caller.
        drop(unsafe { Box::from_raw(value).into_vec() });
    }
}
