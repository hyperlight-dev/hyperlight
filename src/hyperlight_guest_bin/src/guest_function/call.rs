// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

//! Each guest turn handles at most one call from the host and polls ready tasks.
//! Tasks can complete calls from earlier turns in any order.

use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::{
    FunctionCallResult, ValueTypes, Values,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
#[cfg(feature = "async-calls")]
use hyperlight_common::func::{ResultType, ValueTuple};
#[cfg(feature = "async-calls")]
use hyperlight_guest::error::HyperlightGuestError;
use hyperlight_guest::error::Result;
use hyperlight_guest::transport::DispatchAction;
use hyperlight_guest::{bail, task, transport};
use tracing::instrument;

use super::definition::GuestHandler;
use crate::REGISTERED_GUEST_FUNCTIONS;

// The guest can override this weak fallback through #[dispatch] or the C API.
core::arch::global_asm!(
    ".weak guest_dispatch_function",
    ".set guest_dispatch_function, {}",
    sym guest_dispatch_function_default,
);

/// Run one turn before the assembly stub signals a halt.
pub(crate) fn internal_dispatch_function() {
    transport::maybe_refresh();
    crate::refresh_guest_log_level();

    #[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
    let trace = DispatchTrace::start();

    let resp = run_guest_work();

    #[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
    trace.finish();

    transport::finish_turn(resp).expect("Failed to finish the guest turn");
}

/// Run the handler as a guest task and reply with the original call ID.
#[cfg(feature = "async-calls")]
pub(crate) fn spawn_call<R: ResultType<HyperlightGuestError>>(
    cid: u32,
    future: impl Future<Output = R> + 'static,
) {
    task::spawn(async move {
        let val = future.await.into_result().map(ValueTuple::into_value);
        let result = call_result(val);

        transport::publish_h2g_result(cid, result)
            .expect("Failed to send async function call result");
    });
}

/// Run handlers and poll ready tasks outside transport borrows so they can call the host.
fn run_guest_work() -> Option<(u32, FunctionCallResult)> {
    let dispatch = transport::recv_h2g_dispatch().expect("H2G dispatch deserialization failed");

    #[cfg(feature = "libc")]
    crate::refresh_libc_rng();

    let resp = dispatch_call(dispatch);

    // A returned stream's first window can share the response's halt.
    task::run_ready();
    resp
}

/// A synchronous handler can answer either request. Only `AsyncCall` can start
/// a task that publishes its own reply.
///
/// Return `None` for progress or a successful task start. Lookup and startup
/// errors need an immediate reply.
fn dispatch_call(dispatch: DispatchAction) -> Option<(u32, FunctionCallResult)> {
    let (cid, call, may_defer) = match dispatch {
        DispatchAction::Call(cid, call) => (cid, call, false),
        DispatchAction::AsyncCall(cid, call) => (cid, call, true),
        DispatchAction::Progress => return None,
    };

    let _span = tracing::info_span!("call_guest_function", may_defer).entered();

    let error = match resolve_handler(&call) {
        Err(error) => error,
        Ok(GuestHandler::Sync(function)) => {
            let result = call_result(function(call));
            return Some((cid, result));
        }
        #[cfg(feature = "async-calls")]
        Ok(GuestHandler::Async(start)) if may_defer => start(cid, call).err()?,
        #[cfg(feature = "async-calls")]
        Ok(GuestHandler::Async(_)) => {
            let name = &call.function_name;
            let msg = alloc::format!("Guest function {name} requires an async call");
            HyperlightGuestError::new(ErrorCode::GuestError, msg)
        }
    };

    Some((cid, call_result(Err(error))))
}

/// Check registered signatures and leave unknown names to the guest's fallback.
fn resolve_handler(call: &FunctionCall) -> Result<GuestHandler> {
    let call_type = call.function_call_type();

    if call_type != FunctionCallType::Guest {
        bail!("Invalid function call type: {call_type:#?}, should be Guest.");
    }

    let functions = &raw const REGISTERED_GUEST_FUNCTIONS;

    // SAFETY: The single guest vCPU copies the handler before invoking guest code.
    let Some(definition) = (unsafe { (*functions).get(&call.function_name) }) else {
        return Ok(GuestHandler::Sync(guest_dispatch_function));
    };

    let parameter_types: ValueTypes = call.parameters.iter().map(Into::into).collect();
    definition.verify_parameters(&parameter_types)?;

    Ok(definition.function_pointer)
}

/// Both immediate and deferred replies carry the original guest error code.
fn call_result(result: Result<Values>) -> FunctionCallResult {
    FunctionCallResult::new(result.map_err(|err| GuestError::new(err.kind, err.message)))
}

// SAFETY: The guest override and the weak default both use this safe Rust signature.
unsafe extern "Rust" {
    safe fn guest_dispatch_function(call: FunctionCall) -> Result<Values>;
}

/// The dispatch span covers guest work but excludes transport finalization.
#[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
struct DispatchTrace {
    span: Option<tracing::span::EnteredSpan>,
}

#[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
impl DispatchTrace {
    /// The host uses the initial timestamp to place guest spans within the turn.
    fn start() -> Self {
        let span = hyperlight_guest_tracing::is_trace_enabled().then(|| {
            let start_tsc = hyperlight_guest_tracing::invariant_tsc::read_tsc();
            hyperlight_guest_tracing::new_call(start_tsc);

            tracing::info_span!("internal_dispatch_function").entered()
        });

        Self { span }
    }

    /// Exit the dispatch span first because flushing closes all open spans.
    fn finish(self) {
        #[cfg(all(feature = "trace_guest", target_arch = "x86_64"))]
        {
            drop(self.span);
            hyperlight_guest_tracing::flush();
        }
    }
}

#[instrument(skip_all, parent = tracing::Span::current(), level = "Trace")]
fn guest_dispatch_function_default(call: FunctionCall) -> Result<Values> {
    let name = &call.function_name;
    bail!(ErrorCode::GuestFunctionNotFound => "No handler found for function call: {name:#?}");
}
