// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::slice;

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{
    ParameterValue, ReturnType, ReturnValue,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::{ParameterTuple, SupportedReturnType, check_return_type};
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::{bail, transport};

/// Call a host function and convert its response outside the transport borrow.
pub fn call_host_function<T>(
    function_name: &str,
    parameters: Option<Vec<ParameterValue>>,
    return_type: ReturnType,
) -> Result<T>
where
    T: TryFrom<ReturnValue>,
{
    let return_types = slice::from_ref(&return_type);
    let val =
        transport::with_ctx(|ctx| ctx.call_host_function(function_name, parameters, return_types))?;

    let Ok(val) = T::try_from(val) else {
        bail!("G2H: host return value type mismatch");
    };

    Ok(val)
}

pub fn call_host<T>(function_name: impl AsRef<str>, args: impl ParameterTuple) -> Result<T>
where
    T: SupportedReturnType + TryFrom<ReturnValue>,
{
    check_return_type::<T>()?;

    let func = function_name.as_ref();
    let params = Some(args.into_value());

    let val = transport::with_ctx(|ctx| ctx.call_host_function(func, params, T::TYPES))?;
    let Ok(val) = T::try_from(val) else {
        bail!("G2H: host return value type mismatch");
    };

    Ok(val)
}

/// Print a message using the host's print function.
pub fn print_output_with_host_print(function_call: FunctionCall) -> Result<ReturnValue> {
    if let ParameterValue::String(message) = function_call.parameters.unwrap().remove(0) {
        let res = call_host_function::<i32>(
            "HostPrint",
            Some(vec![ParameterValue::String(message)]),
            ReturnType::Int,
        )?;

        Ok(ReturnValue::Int(res))
    } else {
        Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "Wrong Parameters passed to print_output_with_host_print".to_string(),
        ))
    }
}
