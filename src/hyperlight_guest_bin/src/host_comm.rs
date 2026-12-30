// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::format;
use alloc::string::ToString;

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueType, Values, smallvec};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::{Arguments, Parameters, ValueTuple};
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::transport;

/// Call a host function returning values of `return_types` in order.
#[deprecated(note = "Use call_host, or call_host_dynamic for runtime signatures.")]
pub fn call_host_function(
    function_name: &str,
    parameters: Values,
    return_types: &[ValueType],
) -> Result<Values> {
    transport::with_ctx(|ctx| ctx.call_host_function(function_name, parameters, return_types))
}

/// Call a host function returning `T`, and convert its response outside the transport borrow.
///
/// See [supported types](hyperlight_common::func::Arguments#supported-types).
pub fn call_host<'a, T: ValueTuple>(
    function_name: impl AsRef<str>,
    args: impl Arguments<'a>,
) -> Result<T> {
    let func = function_name.as_ref();
    let params = args.into_parameters();

    let values = call_host_dynamic(func, params, T::TYPES)?;
    host_return(values)
}

/// Call a host function returning `T` from a guest task.
/// Queued calls own their arguments.
///
/// The call starts on the first poll. The host runs the function while the guest continues, and
/// the result arrives in a later turn. While as many calls are outstanding as G2H has descriptors,
/// further calls wait in the guest and go out in call order as results arrive.
///
/// Dropping the future cancels a waiting call. After the guest sent the call, dropping the future
/// discards the result, though the function still runs.
#[cfg(feature = "async-calls")]
pub async fn call_host_async<T: ValueTuple>(
    function_name: impl AsRef<str>,
    args: impl ValueTuple,
) -> Result<T> {
    let func = function_name.as_ref();
    let params = args.into_value();

    let call = transport::with_ctx(|ctx| ctx.start_host_call(func, params, T::TYPES));
    host_return(call.await?)
}

/// Convert the values a host function returned to `T`.
fn host_return<T: ValueTuple>(values: Values) -> Result<T> {
    // `?` would report a host reply mismatch with guest argument error codes.
    T::from_value(values).map_err(|err| {
        HyperlightGuestError::new(
            ErrorCode::GuestError,
            format!("G2H: host return value type mismatch: {err}"),
        )
    })
}

/// Queue a host call without waiting for a reply. A full queue can force a wait.
///
/// Success means the call is queued, not that it ran. The host runs posts in order
/// and discards return values. A callback error fails the enclosing guest operation.
pub fn post_host_function(function_name: &str, parameters: Values) -> Result<()> {
    transport::with_ctx(|ctx| ctx.post_host_function(function_name, parameters))
}

/// Post typed arguments without waiting for a reply. See [`post_host_function`].
pub fn post_host<'a>(function_name: impl AsRef<str>, args: impl Arguments<'a>) -> Result<()> {
    let func = function_name.as_ref();
    let params = args.into_parameters();
    transport::with_ctx(|ctx| ctx.post_host(func, params))
}

/// Call a host function with runtime parameter and return types.
///
/// Strings and bytes are borrowed until publication. Stream readers move to the host.
pub fn call_host_dynamic<'a>(
    function_name: &str,
    parameters: impl Into<Parameters<'a>>,
    return_types: &[ValueType],
) -> Result<Values> {
    let parameters = parameters.into();
    transport::with_ctx(|ctx| ctx.call_host(function_name, parameters, return_types))
}

/// Print a message using the host's print function.
#[deprecated(note = "Use call_host::<i32>(\"HostPrint\", message.as_str()).")]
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
