// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::format;
use alloc::string::ToString;

use hyperlight_common::flatbuffer_wrappers::function_call::{
    FunctionCall, FunctionCallType, OutgoingCall,
};
use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueType, Values, smallvec};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::{Arguments, ValueTuple, with_value_args};
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::transport;

/// Call a host function returning values of `return_types` in order.
pub fn call_host_function(
    function_name: &str,
    parameters: Values,
    return_types: &[ValueType],
) -> Result<Values> {
    with_value_args(parameters, |args, readers| {
        let call = OutgoingCall::new(
            function_name,
            args,
            readers,
            FunctionCallType::Host,
            return_types,
        );

        transport::with_ctx(|ctx| ctx.call_host(call))
    })
}

/// Call a host function with borrowed `args` returning `T`, and convert its response outside the
/// transport borrow.
pub fn call_host<T: ValueTuple>(function_name: impl AsRef<str>, args: impl Arguments) -> Result<T> {
    let function_name = function_name.as_ref();
    let values = args.with_args(|args, readers| {
        let call = OutgoingCall::new(
            function_name,
            args,
            readers,
            FunctionCallType::Host,
            T::TYPES,
        );

        transport::with_ctx(|ctx| ctx.call_host(call))
    })?;

    // `?` would report a host reply mismatch with guest argument error codes.
    T::from_value(values).map_err(|err| {
        HyperlightGuestError::new(
            ErrorCode::GuestError,
            format!("G2H: host return value type mismatch: {err}"),
        )
    })
}

/// Print a message using the host's print function.
pub fn print_output_with_host_print(function_call: FunctionCall) -> Result<Values> {
    if let Some(Value::String(message)) = function_call.parameters.into_iter().next() {
        let res = call_host::<i32>("HostPrint", message.as_str())?;

        Ok(smallvec![Value::Int(res)])
    } else {
        Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "Wrong Parameters passed to print_output_with_host_print".to_string(),
        ))
    }
}
