// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::format;
use alloc::vec::Vec;

use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::{
    FunctionCallResult, ValueType, Values,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::transport::DispatchAction;
use hyperlight_guest::{bail, transport};
use tracing::instrument;

use crate::REGISTERED_GUEST_FUNCTIONS;

core::arch::global_asm!(
    ".weak guest_dispatch_function",
    ".set guest_dispatch_function, {}",
    sym guest_dispatch_function_default,
);

#[tracing::instrument(skip_all, parent = tracing::Span::current(), level= "Trace")]
fn guest_dispatch_function_default(function_call: FunctionCall) -> Result<Values> {
    let name = &function_call.function_name;
    bail!(ErrorCode::GuestFunctionNotFound => "No handler found for function call: {name:#?}");
}

#[instrument(skip_all, level = "Info")]
pub(crate) fn call_guest_function(function_call: FunctionCall) -> Result<Values> {
    // Validate this is a Guest Function Call
    if function_call.function_call_type() != FunctionCallType::Guest {
        return Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            format!(
                "Invalid function call type: {:#?}, should be Guest.",
                function_call.function_call_type()
            ),
        ));
    }

    // Find the function definition for the function call.
    // Use &raw const to get an immutable reference to the static HashMap
    // this is to avoid the clippy warning "shared reference to mutable static"
    #[allow(clippy::deref_addrof)]
    if let Some(registered_function_definition) =
        unsafe { (*(&raw const REGISTERED_GUEST_FUNCTIONS)).get(&function_call.function_name) }
    {
        let function_call_parameter_types: Vec<ValueType> =
            function_call.parameters.iter().map(|p| p.into()).collect();

        // Verify that the function call has the correct parameter types and length.
        registered_function_definition.verify_parameters(&function_call_parameter_types)?;

        match registered_function_definition.function_pointer {
            crate::MaybeAsyncGuestFunc::Sync(sf) => (sf)(function_call),
            #[cfg(feature = "streams")]
            crate::MaybeAsyncGuestFunc::Async(af) => {
                use hyperlight_common::flatbuffer_wrappers::function_types::{Value, smallvec};
                use hyperlight_common::transport::ExternalValues;
                Ok(smallvec![Value::StreamReader(
                    hyperlight_guest::future::produce(alloc::boxed::Box::into_pin((af)(
                        function_call,
                    )))
                    .into_stream_with(|rv| {
                        let mut ext = ExternalValues::new();
                        let mut fcr_bytes = Vec::new();
                        let fcr = FunctionCallResult::new(Ok(rv));
                        fcr.encode(&mut fcr_bytes, &mut ext, &[]).unwrap();
                        use bytes::BufMut;
                        let mut bytes = bytes::BytesMut::new();
                        bytes.put_u64_ne(ext.total_len() as u64);
                        ext.chunks().for_each(|bs| bytes.put_slice(bs));
                        bytes.put_slice(&fcr_bytes);
                        bytes.into()
                    }),
                )])
            }
        }
    } else {
        // The given function is not registered. The guest should implement a function called
        // guest_dispatch_function to handle this.
        unsafe extern "Rust" {
            fn guest_dispatch_function(function_call: FunctionCall) -> Result<Values>;
        }

        unsafe { guest_dispatch_function(function_call) }
    }
}

pub(crate) fn internal_dispatch_function() {
    transport::maybe_refresh();
    crate::refresh_guest_log_level();

    // Read the current TSC to report it to the host with the spans/events
    // This helps calculating the timestamps relative to the guest call
    #[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
    let entered = hyperlight_guest_tracing::is_trace_enabled().then(|| {
        let guest_start_tsc = hyperlight_guest_tracing::invariant_tsc::read_tsc();
        // Reset the trace state for the new guest function call with the new start TSC
        // This clears any existing spans/events from previous calls ensuring a clean state
        hyperlight_guest_tracing::new_call(guest_start_tsc);

        tracing::span!(tracing::Level::INFO, "internal_dispatch_function").entered()
    });

    let dispatch = transport::with_ctx(|ctx| ctx.recv_h2g_dispatch())
        .expect("H2G dispatch deserialization failed");

    #[cfg(feature = "libc")]
    crate::refresh_libc_rng();

    let response = match dispatch {
        DispatchAction::Call(cid, fc) => {
            let res = call_guest_function(fc).map_err(|err| GuestError::new(err.kind, err.message));
            Some((cid, FunctionCallResult::new(res)))
        }
        DispatchAction::Progress => None,
    };

    // A returned stream's first window can share the response's halt.
    hyperlight_guest::task::run_ready();

    // All this tracing logic shall be done right before the call to `hlt` which is done after this
    // function returns
    #[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
    {
        // This span captures the internal dispatch function only, without tracing internals.
        // Close the span before flushing to ensure that the `flush` call is not included in the span
        // NOTE: This is necessary to avoid closing the span twice. Flush closes all the open
        // spans, when preparing to close a guest function call context.
        // It is not mandatory, though, but avoids a warning on the host that alerts a spans
        // that has not been opened but is being closed.
        if let Some(entered) = entered {
            entered.exit();
        }

        // Ensure that any tracing output during the call is flushed to
        // the host, if necessary.
        hyperlight_guest_tracing::flush();
    }

    match response {
        Some((cid, result)) => transport::with_ctx(|ctx| {
            ctx.send_h2g_result(cid, result)
                .expect("Failed to send function call result");
        }),
        None => transport::with_ctx(|ctx| {
            ctx.finish_progress_turn()
                .expect("Failed to finish the progress turn");
        }),
    }
}
