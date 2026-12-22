// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::boxed::Box;
use alloc::slice;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char};
use core::ptr::NonNull;

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{ValueType, Values};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::ValueTuple;
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::transport;
use hyperlight_guest_bin::guest_function::definition::GuestFunctionDefinition;
use hyperlight_guest_bin::guest_function::register::GuestFunctionRegister;

use crate::error::take_guest_error;
use crate::types::{
    FfiArgument, FfiFunctionCall, FfiReturnValue, FfiValueType, OwnedFfiFunctionCall,
};

static mut REGISTERED_C_GUEST_FUNCTIONS: GuestFunctionRegister<CGuestFunc> =
    GuestFunctionRegister::new();
static mut LAST_HOST_RESULT: Option<Result<Values>> = None;

type CGuestFunc = extern "C" fn(&FfiFunctionCall) -> *mut FfiReturnValue;

core::arch::global_asm!(
    ".weak c_guest_dispatch_function",
    ".set c_guest_dispatch_function, {}",
    sym c_guest_dispatch_function_default,
);

extern "C" fn c_guest_dispatch_function_default(
    _function_call: &FfiFunctionCall,
) -> *mut FfiReturnValue {
    // Null surfaces as ErrorCode::GuestFunctionNotFound
    core::ptr::null_mut()
}

unsafe extern "C" {
    // The C guest supplies this fallback. Non-null results come from hl_result_from_*.
    fn c_guest_dispatch_function(function_call: &FfiFunctionCall) -> *mut FfiReturnValue;
}

#[unsafe(no_mangle)]
pub fn guest_dispatch_function(function_call: FunctionCall) -> Result<Values> {
    // Discard an error left by guest code outside the current dispatch.
    let _ = take_guest_error();

    let registry = &raw const REGISTERED_C_GUEST_FUNCTIONS;
    // SAFETY: Guest execution is serialized. The registry borrow ends before C runs.
    let registered_func =
        if let Some(definition) = unsafe { (&*registry).get(&function_call.function_name) } {
            let function_call_parameter_types: Vec<ValueType> =
                function_call.parameters.iter().map(|p| p.into()).collect();
            definition.verify_parameters(&function_call_parameter_types)?;
            Some(definition.function_pointer)
        } else {
            None
        };

    let ffi_func_call = OwnedFfiFunctionCall::from_function_call(function_call)?;
    let function_result = match registered_func {
        Some(callback) => callback(ffi_func_call.as_ffi()),
        // SAFETY: The call owner keeps all borrowed C arguments alive.
        None => unsafe { c_guest_dispatch_function(ffi_func_call.as_ffi()) },
    };
    let function_result = NonNull::new(function_result).map(|result| {
        // SAFETY: C callbacks transfer ownership of an hl_result_from_* allocation.
        unsafe { Box::from_raw(result.as_ptr()) }
    });

    if let Some(error) = take_guest_error() {
        return Err(error);
    }

    let Some(function_result) = function_result else {
        // SAFETY: The call owner keeps the NUL-terminated name alive.
        let function_name = unsafe { ffi_func_call.as_ffi().function_name() }.into_owned();
        let error = match registered_func {
            Some(_) => HyperlightGuestError::new(
                ErrorCode::GuestError,
                alloc::format!("C guest function {function_name:?} returned null"),
            ),
            None => HyperlightGuestError::new(ErrorCode::GuestFunctionNotFound, function_name),
        };
        return Err(error);
    };

    // SAFETY: C callbacks return values created by hl_result_from_*.
    let value = unsafe { (*function_result).into_return_value() };
    Ok(value.into_iter().collect())
}

#[unsafe(no_mangle)]
pub extern "C" fn hl_register_function_definition(
    function_name: *const c_char,
    func_ptr: CGuestFunc,
    param_no: usize,
    params_type: *const FfiValueType,
    return_type: FfiValueType,
) {
    let func_name = unsafe { CStr::from_ptr(function_name).to_string_lossy().into_owned() };

    let func_params = if param_no == 0 {
        Vec::new()
    } else {
        // SAFETY: C callers pass `param_no` parameter types.
        unsafe { slice::from_raw_parts(params_type, param_no) }
            .iter()
            .map(|ty| {
                ty.value_type()
                    .expect("C guest functions cannot take void parameters")
            })
            .collect()
    };

    let func_def = GuestFunctionDefinition::new(
        func_name,
        func_params,
        return_type.value_type().into_iter().collect(),
        func_ptr,
    );

    let registry = &raw mut REGISTERED_C_GUEST_FUNCTIONS;
    // SAFETY: Single vCPU guest execution serializes registry access.
    unsafe { (&mut *registry).register(func_def) };
}

/// Call a host function. Arguments are encoded from the C buffers in place.
/// The return value can be retrieved with `hl_get_host_return_value_as_*`
/// immediately after.
///
/// # Safety
///
/// `function_call` must have a NUL-terminated name and `parameters_len`
/// initialized parameters whose tags match their values. Every string must be
/// NUL-terminated and every byte span readable for its length. All of them must
/// stay valid and unchanged until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hl_call_host_function(function_call: &FfiFunctionCall) {
    // SAFETY: required by the caller.
    let func_name = unsafe { function_call.function_name() };
    // SAFETY: required by the caller.
    let arguments = unsafe { function_call.parameters() }
        .iter()
        // SAFETY: required by the caller.
        .map(|parameter| unsafe { parameter.to_argument() })
        .collect::<Vec<_>>();
    let parameters = arguments.iter().map(FfiArgument::as_parameter).collect();
    let return_type = unsafe { function_call.copy_return_type() };

    let result = transport::with_ctx(|ctx| {
        ctx.call_host(&func_name, parameters, return_type.value_type().as_slice())
    });
    // SAFETY: Single vCPU guest execution serializes access to this slot.
    let _ = unsafe { (&raw mut LAST_HOST_RESULT).replace(Some(result)) };
}

/// Queue a host call without a reply. The return type is ignored.
/// Panics if the call cannot be queued.
///
/// # Safety
/// The name must be a live NUL-terminated string. Parameter pointers must be valid
/// for their declared lengths until this function returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hl_post_host_function(function_call: &FfiFunctionCall) {
    // SAFETY: The caller keeps the name and parameter storage valid during publication.
    let name = unsafe { function_call.function_name() };
    // SAFETY: Required by the caller.
    let arguments = unsafe { function_call.parameters() }
        .iter()
        // SAFETY: Required by the caller.
        .map(|parameter| unsafe { parameter.to_argument() })
        .collect::<Vec<_>>();
    let parameters = arguments.iter().map(FfiArgument::as_parameter).collect();

    transport::with_ctx(|ctx| ctx.post_host(&name, parameters))
        .expect("Failed to post a host function call");
}

/// Retrieve the return value stashed by the last `hl_call_host_function`.
///
/// Panics if no value was stashed, the host returned an error, or the type differs.
pub(crate) fn take_last_host_return<T: ValueTuple>() -> T {
    // SAFETY: Single vCPU guest execution serializes access to this slot.
    let values = unsafe { (&raw mut LAST_HOST_RESULT).replace(None) }
        .expect("No host return value available")
        .expect("Host function returned an error");

    match T::from_value(values) {
        Ok(value) => value,
        Err(_) => panic!("Host return value type mismatch"),
    }
}
