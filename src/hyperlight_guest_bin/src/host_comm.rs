// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{
    ParameterValue, ReturnType, ReturnValue,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::{Arguments, SupportedReturnType};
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
    let val =
        transport::with_ctx(|ctx| ctx.call_host_function(function_name, parameters, return_type))?;

    let Ok(val) = T::try_from(val) else {
        bail!("G2H: host return value type mismatch");
    };

    Ok(val)
}

/// Call a host function with borrowed arguments and decode its return value.
///
/// See [supported types](hyperlight_common::func::Arguments#supported-types).
pub fn call_host<'a, T>(function_name: impl AsRef<str>, args: impl Arguments<'a>) -> Result<T>
where
    T: SupportedReturnType + TryFrom<ReturnValue>,
{
    let function_name = function_name.as_ref();
    let parameters = args.into_parameters();
    let val = transport::with_ctx(|ctx| ctx.call_host(function_name, parameters, T::TYPE))?;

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
