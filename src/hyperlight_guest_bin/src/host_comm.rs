// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::format;
use alloc::string::ToString;
#[cfg(feature = "async-calls")]
use core::pin::Pin;
#[cfg(feature = "async-calls")]
use core::task::{Context, Poll, ready};

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueType, Values, smallvec};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::ValueTuple;
use hyperlight_guest::error::{HyperlightGuestError, Result};
#[cfg(feature = "async-calls")]
use hyperlight_guest::task;
use hyperlight_guest::transport;
#[cfg(feature = "async-calls")]
use hyperlight_guest::transport::HostCall;

/// Call a host function returning values of `return_types` in order.
pub fn call_host_function(
    function_name: &str,
    parameters: Values,
    return_types: &[ValueType],
) -> Result<Values> {
    transport::with_ctx(|ctx| ctx.call_host_function(function_name, parameters, return_types))
}

/// Call a host function returning `T`, and convert its response outside the transport borrow.
pub fn call_host<T: ValueTuple>(
    function_name: impl AsRef<str>,
    args: impl ValueTuple,
) -> Result<T> {
    let func = function_name.as_ref();
    let params = args.into_value();

    let values = transport::with_ctx(|ctx| ctx.call_host_function(func, params, T::TYPES))?;
    host_return(values)
}

/// Call a host function returning `T` from a guest task.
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
    host_return(start_host::<T>(function_name, args).await?)
}

/// Call a host function like [`call_host_async`], and convert its result with `map`.
///
/// If the future drops after its first poll, a task finishes the call, even one that still waits,
/// and drops the converted result. So resources that the arguments or the result own never leak.
#[cfg(feature = "async-calls")]
#[doc(hidden)]
pub async fn call_host_async_with<T: ValueTuple, R: 'static>(
    function_name: impl AsRef<str>,
    args: impl ValueTuple,
    map: fn(T) -> R,
) -> Result<R> {
    let call = Some(start_host::<T>(function_name, args));
    MappedCall { call, map }.await
}

/// Start an async call of a host function returning `T`.
#[cfg(feature = "async-calls")]
fn start_host<T: ValueTuple>(function_name: impl AsRef<str>, args: impl ValueTuple) -> HostCall {
    let func = function_name.as_ref();
    let params = args.into_value();

    transport::with_ctx(|ctx| ctx.start_host_call(func, params, T::TYPES))
}

/// A host call and the conversion of its result. It moves to a task if it drops first.
#[cfg(feature = "async-calls")]
struct MappedCall<T: ValueTuple, R: 'static> {
    /// The call, until its result arrives.
    call: Option<HostCall>,
    map: fn(T) -> R,
}

#[cfg(feature = "async-calls")]
impl<T: ValueTuple, R: 'static> Future for MappedCall<T, R> {
    type Output = Result<R>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(call) = &mut self.call else {
            panic!("host call polled after its result arrived");
        };

        let values = ready!(Pin::new(call).poll(cx));
        self.call = None;

        Poll::Ready(values.and_then(host_return).map(self.map))
    }
}

#[cfg(feature = "async-calls")]
impl<T: ValueTuple, R: 'static> Drop for MappedCall<T, R> {
    fn drop(&mut self) {
        let Some(call) = self.call.take() else {
            return;
        };

        let call = Self {
            call: Some(call),
            map: self.map,
        };

        task::spawn(async move { drop(call.await) });
    }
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
pub fn post_host(function_name: impl AsRef<str>, args: impl ValueTuple) -> Result<()> {
    post_host_function(function_name.as_ref(), args.into_value())
}

/// Print a message using the host's print function.
pub fn print_output_with_host_print(function_call: FunctionCall) -> Result<Values> {
    if let Some(Value::String(message)) = function_call.parameters.into_iter().next() {
        let res = call_host::<i32>("HostPrint", (message,))?;

        Ok(smallvec![Value::Int(res)])
    } else {
        Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "Wrong Parameters passed to print_output_with_host_print".to_string(),
        ))
    }
}
